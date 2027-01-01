package io.terrakube.api.rs.checks.job;

import com.yahoo.elide.annotation.SecurityCheck;
import com.yahoo.elide.core.Path;
import com.yahoo.elide.core.filter.expression.AndFilterExpression;
import com.yahoo.elide.core.filter.expression.FilterExpression;
import com.yahoo.elide.core.filter.expression.OrFilterExpression;
import com.yahoo.elide.core.filter.predicates.FalsePredicate;
import com.yahoo.elide.core.filter.predicates.FilterPredicate;
import com.yahoo.elide.core.filter.predicates.InPredicate;
import com.yahoo.elide.core.security.RequestScope;
import com.yahoo.elide.core.security.checks.FilterExpressionCheck;
import com.yahoo.elide.core.type.Type;
import io.terrakube.api.plugin.security.groups.GroupService;
import io.terrakube.api.plugin.security.request.RequestScopedMemo;
import io.terrakube.api.plugin.security.token.ExecutorServiceScope;
import io.terrakube.api.plugin.security.token.InternalTokenClassifier;
import io.terrakube.api.plugin.security.token.InternalTokenType;
import io.terrakube.api.repository.AccessRepository;
import io.terrakube.api.repository.AccessRepository.WorkspaceAccessScope;
import io.terrakube.api.repository.ProjectAccessRepository;
import io.terrakube.api.repository.ProjectAccessRepository.ProjectAccessScope;
import io.terrakube.api.repository.TeamRepository;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.team.Team;
import org.hibernate.Hibernate;
import org.hibernate.proxy.HibernateProxy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Filter-expression counterpart to {@code TeamViewJob}, {@code TeamProjectLimitedViewJob},
 * {@code TeamLimitedViewJob}, and {@code ExecutorReadJob} so Elide can paginate and sort {@link Job}
 * server-side while keeping cross-org consistency checks intact.
 */
@SecurityCheck(JobReadFilter.RULE)
public class JobReadFilter extends FilterExpressionCheck<Job> {

    public static final String RULE = "job read filter";

    static final int GROUP_BATCH_SIZE = 500;
    static final int MAX_INLINED_IDS = 500;

    private final GroupService groupService;
    private final ExecutorServiceScope executorServiceScope;
    private final TeamRepository teamRepository;
    private final ProjectAccessRepository projectAccessRepository;
    private final AccessRepository accessRepository;
    private final int maxInlinedIds;

    @Autowired
    public JobReadFilter(
            GroupService groupService,
            ExecutorServiceScope executorServiceScope,
            TeamRepository teamRepository,
            ProjectAccessRepository projectAccessRepository,
            AccessRepository accessRepository) {
        this(groupService, executorServiceScope, teamRepository, projectAccessRepository, accessRepository, MAX_INLINED_IDS);
    }

    public JobReadFilter(
            GroupService groupService,
            ExecutorServiceScope executorServiceScope,
            TeamRepository teamRepository,
            ProjectAccessRepository projectAccessRepository,
            AccessRepository accessRepository,
            int maxInlinedIds) {
        this.groupService = groupService;
        this.executorServiceScope = executorServiceScope;
        this.teamRepository = teamRepository;
        this.projectAccessRepository = projectAccessRepository;
        this.accessRepository = accessRepository;
        this.maxInlinedIds = maxInlinedIds;
    }

    @Override
    public FilterExpression getFilterExpression(Type<?> entityClass, RequestScope requestScope) {
        if (requestScope.getUser() != null && requestScope.getUser().getPrincipal() instanceof JwtAuthenticationToken jwt) {
            Map<String, Object> claims = jwt.getTokenAttributes();
            InternalTokenType tokenType = InternalTokenClassifier.classify(claims);
            if (tokenType == InternalTokenType.WORKSPACE_EXECUTOR) {
                return executorFilter(entityClass, requestScope, claims);
            }
            // Decided here as a filter (not via OperationCheck "user is an executor service") so Elide
            // keeps server-side pagination enabled on Job for all callers (same pattern as WorkspaceReadFilter).
            if (tokenType == InternalTokenType.EXECUTOR_SERVICE) {
                return executorServiceScope.boundJob(claims)
                        .map(Job::getId)
                        .<FilterExpression>map(id -> new InPredicate(path(entityClass, requestScope, "id"), id))
                        .orElseGet(() -> new FalsePredicate(path(entityClass, requestScope, "id")));
            }
            if (tokenType != InternalTokenType.NOT_INTERNAL) {
                return new FalsePredicate(path(entityClass, requestScope, "id"));
            }
        }

        Set<String> groups = groupService.getEffectiveGroups(requestScope.getUser());
        if (groups.isEmpty()) {
            return new FalsePredicate(path(entityClass, requestScope, "id"));
        }

        ResolvedJobAccess access = resolveAccessMemoized(groups);
        List<FilterExpression> branches = new ArrayList<>();

        if (access.orgIds().size() > maxInlinedIds) {
            branches.add(new InPredicate(
                    path(entityClass, requestScope, "workspace.organization.team.name"),
                    groups.toArray()));
        } else if (!access.orgIds().isEmpty()) {
            Object[] orgArray = access.orgIds().toArray();
            branches.add(new AndFilterExpression(
                    new InPredicate(path(entityClass, requestScope, "organization.id"), orgArray),
                    new InPredicate(path(entityClass, requestScope, "workspace.organization.id"), orgArray)));
        }

        if (access.projectOrgById().size() > maxInlinedIds) {
            branches.add(new InPredicate(
                    path(entityClass, requestScope, "workspace.project.projectAccess.name"),
                    groups.toArray()));
        } else if (!access.projectOrgById().isEmpty()) {
            branches.add(new AndFilterExpression(
                    new InPredicate(
                            path(entityClass, requestScope, "workspace.project.id"),
                            access.projectOrgById().keySet().toArray()),
                    new InPredicate(
                            path(entityClass, requestScope, "organization.id"),
                            new LinkedHashSet<>(access.projectOrgById().values()).toArray())));
        }

        if (access.workspaceOrgById().size() > maxInlinedIds) {
            branches.add(new InPredicate(
                    path(entityClass, requestScope, "workspace.access.name"),
                    groups.toArray()));
        } else if (!access.workspaceOrgById().isEmpty()) {
            branches.add(new AndFilterExpression(
                    new InPredicate(
                            path(entityClass, requestScope, "workspace.id"),
                            access.workspaceOrgById().keySet().toArray()),
                    new InPredicate(
                            path(entityClass, requestScope, "organization.id"),
                            new LinkedHashSet<>(access.workspaceOrgById().values()).toArray())));
        }

        if (branches.isEmpty()) {
            return new FalsePredicate(path(entityClass, requestScope, "id"));
        }
        FilterExpression combined = branches.get(0);
        for (int i = 1; i < branches.size(); i++) {
            combined = new OrFilterExpression(combined, branches.get(i));
        }
        return combined;
    }

    @Override
    public boolean applyPredicateToObject(Job job, FilterPredicate predicate, RequestScope requestScope) {
        if (job == null) {
            return false;
        }
        if (requestScope.getUser() != null && requestScope.getUser().getPrincipal() instanceof JwtAuthenticationToken jwt) {
            Map<String, Object> claims = jwt.getTokenAttributes();
            InternalTokenType tokenType = InternalTokenClassifier.classify(claims);
            if (tokenType == InternalTokenType.WORKSPACE_EXECUTOR) {
                return executorMatchesJob(job, claims);
            }
            if (tokenType == InternalTokenType.EXECUTOR_SERVICE) {
                return executorServiceScope.coversJob(claims, job);
            }
            if (tokenType != InternalTokenType.NOT_INTERNAL) {
                return false;
            }
        }

        if (job.getWorkspace() == null || job.getOrganization() == null) {
            return false;
        }
        UUID jobOrgId = extractId(job.getOrganization(), () -> job.getOrganization().getId());
        UUID wsOrgId = extractId(job.getWorkspace().getOrganization(), () -> job.getWorkspace().getOrganization().getId());
        if (jobOrgId == null || wsOrgId == null || !jobOrgId.equals(wsOrgId)) {
            return false;
        }

        Set<String> groups = groupService.getEffectiveGroups(requestScope.getUser());
        if (groups.isEmpty()) {
            return false;
        }

        UUID projectId = extractId(job.getWorkspace().getProject(), () -> job.getWorkspace().getProject().getId());
        UUID wsId = extractId(job.getWorkspace(), () -> job.getWorkspace().getId());
        ResolvedJobAccess access = resolveAccessMemoized(groups);
        if (access.orgIds().contains(jobOrgId)) {
            return true;
        }
        if (projectId != null && jobOrgId.equals(access.projectOrgById().get(projectId))) {
            return true;
        }
        if (wsId != null && jobOrgId.equals(access.workspaceOrgById().get(wsId))) {
            return true;
        }

        return hasInitializedOrgAccess(job, groups)
                || hasInitializedProjectAccess(job, groups)
                || hasInitializedWorkspaceAccess(job, groups);
    }

    private FilterExpression executorFilter(Type<?> entityClass, RequestScope requestScope, Map<String, Object> claims) {
        UUID wsId = parseUuid(claims.get("workspaceId"));
        if (wsId == null) {
            return new FalsePredicate(path(entityClass, requestScope, "id"));
        }
        FilterExpression expr = new InPredicate(path(entityClass, requestScope, "workspace.id"), wsId);

        Object jobIdClaim = claims.get("jobId");
        if (jobIdClaim != null) {
            Integer jobId = parseInt(jobIdClaim);
            if (jobId == null) {
                return new FalsePredicate(path(entityClass, requestScope, "id"));
            }
            expr = new AndFilterExpression(expr, new InPredicate(path(entityClass, requestScope, "id"), jobId));
        }

        Object orgIdClaim = claims.get("organizationId");
        if (orgIdClaim != null) {
            UUID orgId = parseUuid(orgIdClaim);
            if (orgId == null) {
                return new FalsePredicate(path(entityClass, requestScope, "id"));
            }
            expr = new AndFilterExpression(expr, new InPredicate(path(entityClass, requestScope, "organization.id"), orgId));
        }
        return expr;
    }

    private static boolean executorMatchesJob(Job job, Map<String, Object> claims) {
        UUID wsId = parseUuid(claims.get("workspaceId"));
        UUID jobWsId = job.getWorkspace() != null ? extractId(job.getWorkspace(), () -> job.getWorkspace().getId()) : null;
        if (wsId == null || !wsId.equals(jobWsId)) {
            return false;
        }
        Object jobIdClaim = claims.get("jobId");
        if (jobIdClaim != null) {
            Integer expectedJobId = parseInt(jobIdClaim);
            if (expectedJobId == null || job.getId() != expectedJobId) {
                return false;
            }
        }
        Object orgIdClaim = claims.get("organizationId");
        if (orgIdClaim != null) {
            UUID expectedOrgId = parseUuid(orgIdClaim);
            UUID jobOrgId = job.getOrganization() != null ? extractId(job.getOrganization(), () -> job.getOrganization().getId()) : null;
            if (expectedOrgId == null || (jobOrgId != null && !expectedOrgId.equals(jobOrgId))) {
                return false;
            }
        }
        return true;
    }

    private ResolvedJobAccess resolveAccessMemoized(Set<String> groups) {
        Set<String> keyGroups = Set.copyOf(groups);
        return RequestScopedMemo.memoize(
                JobReadFilter.class.getName(),
                List.of(keyGroups),
                () -> resolveAccess(keyGroups));
    }

    private ResolvedJobAccess resolveAccess(Set<String> groups) {
        Set<UUID> orgIds = new LinkedHashSet<>();
        Map<UUID, UUID> projectOrgById = new LinkedHashMap<>();
        Map<UUID, UUID> workspaceOrgById = new LinkedHashMap<>();

        List<String> names = List.copyOf(groups);
        List<ProjectAccessScope> projectScopes = new ArrayList<>();
        List<WorkspaceAccessScope> workspaceScopes = new ArrayList<>();

        for (int start = 0; start < names.size(); start += GROUP_BATCH_SIZE) {
            List<String> chunk = names.subList(start, Math.min(names.size(), start + GROUP_BATCH_SIZE));
            List<Team> teams = teamRepository.findAllByNameInAndOrganizationDisabledFalse(chunk);
            if (teams != null) {
                for (Team team : teams) {
                    if (team == null || team.getOrganization() == null || !groups.contains(team.getName())) {
                        continue;
                    }
                    UUID orgId = extractId(team.getOrganization(), () -> team.getOrganization().getId());
                    if (orgId != null) {
                        orgIds.add(orgId);
                    }
                }
            }
            List<ProjectAccessScope> ps = projectAccessRepository.findAccessibleProjectsByNameIn(chunk);
            if (ps != null) {
                projectScopes.addAll(ps);
            }
            List<WorkspaceAccessScope> ws = accessRepository.findAccessibleWorkspacesByNameIn(chunk);
            if (ws != null) {
                workspaceScopes.addAll(ws);
            }
        }

        for (ProjectAccessScope scope : projectScopes) {
            if (scope == null || scope.getProjectId() == null || scope.getOrganizationId() == null) {
                continue;
            }
            if (!orgIds.contains(scope.getOrganizationId())) {
                projectOrgById.put(scope.getProjectId(), scope.getOrganizationId());
            }
        }
        for (WorkspaceAccessScope scope : workspaceScopes) {
            if (scope == null || scope.getWorkspaceId() == null || scope.getOrganizationId() == null) {
                continue;
            }
            if (orgIds.contains(scope.getOrganizationId())) {
                continue;
            }
            if (scope.getProjectId() != null && projectOrgById.containsKey(scope.getProjectId())) {
                continue;
            }
            workspaceOrgById.put(scope.getWorkspaceId(), scope.getOrganizationId());
        }
        return new ResolvedJobAccess(
                Collections.unmodifiableSet(orgIds),
                Collections.unmodifiableMap(projectOrgById),
                Collections.unmodifiableMap(workspaceOrgById));
    }

    private static boolean hasInitializedOrgAccess(Job job, Set<String> groups) {
        if (!Hibernate.isInitialized(job.getWorkspace()) || !Hibernate.isInitialized(job.getWorkspace().getOrganization())) {
            return false;
        }
        List<Team> teams = job.getWorkspace().getOrganization().getTeam();
        return teams != null && Hibernate.isInitialized(teams) && teams.stream().anyMatch(t -> groups.contains(t.getName()));
    }

    private static boolean hasInitializedProjectAccess(Job job, Set<String> groups) {
        if (!Hibernate.isInitialized(job.getWorkspace()) || job.getWorkspace().getProject() == null
                || !Hibernate.isInitialized(job.getWorkspace().getProject())) {
            return false;
        }
        var pa = job.getWorkspace().getProject().getProjectAccess();
        return pa != null && Hibernate.isInitialized(pa) && pa.stream().anyMatch(a -> groups.contains(a.getName()));
    }

    private static boolean hasInitializedWorkspaceAccess(Job job, Set<String> groups) {
        if (!Hibernate.isInitialized(job.getWorkspace())) {
            return false;
        }
        var access = job.getWorkspace().getAccess();
        return access != null && Hibernate.isInitialized(access) && access.stream().anyMatch(a -> groups.contains(a.getName()));
    }

    private static UUID extractId(Object entity, Supplier<UUID> idGetter) {
        if (entity == null) {
            return null;
        }
        if (entity instanceof HibernateProxy proxy) {
            Object id = proxy.getHibernateLazyInitializer().getIdentifier();
            return id instanceof UUID uuid ? uuid : null;
        }
        return idGetter.get();
    }

    private static UUID parseUuid(Object raw) {
        if (raw == null) {
            return null;
        }
        try {
            return UUID.fromString(raw.toString().trim());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static Integer parseInt(Object raw) {
        try {
            return Integer.parseInt(raw.toString().trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private Path path(Type<?> entityClass, RequestScope requestScope, String field) {
        return new Path(entityClass, coreScope(requestScope).getDictionary(), field);
    }

    private record ResolvedJobAccess(
            Set<UUID> orgIds,
            Map<UUID, UUID> projectOrgById,
            Map<UUID, UUID> workspaceOrgById) {
    }
}
