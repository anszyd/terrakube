package io.terrakube.api.rs.checks.workspace;

import com.yahoo.elide.annotation.SecurityCheck;
import com.yahoo.elide.core.Path;
import com.yahoo.elide.core.filter.expression.AndFilterExpression;
import com.yahoo.elide.core.filter.expression.FilterExpression;
import com.yahoo.elide.core.filter.expression.OrFilterExpression;
import com.yahoo.elide.core.filter.predicates.FalsePredicate;
import com.yahoo.elide.core.filter.predicates.FilterPredicate;
import com.yahoo.elide.core.filter.predicates.InInsensitivePredicate;
import com.yahoo.elide.core.filter.predicates.InPredicate;
import com.yahoo.elide.core.filter.predicates.IsNullPredicate;
import com.yahoo.elide.core.security.RequestScope;
import com.yahoo.elide.core.security.checks.FilterExpressionCheck;
import com.yahoo.elide.core.type.Type;
import io.terrakube.api.plugin.security.groups.GroupService;
import io.terrakube.api.plugin.security.rbac.RbacService;
import io.terrakube.api.plugin.security.request.RequestScopedMemo;
import io.terrakube.api.plugin.security.token.ExecutorServiceScope;
import io.terrakube.api.plugin.security.token.InternalTokenClassifier;
import io.terrakube.api.plugin.security.token.InternalTokenType;
import io.terrakube.api.repository.AccessRepository;
import io.terrakube.api.repository.AccessRepository.WorkspaceAccessScope;
import io.terrakube.api.repository.ProjectAccessRepository;
import io.terrakube.api.repository.ProjectAccessRepository.ProjectAccessScope;
import io.terrakube.api.repository.TeamRepository;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.workspace.Workspace;
import org.hibernate.Hibernate;
import org.hibernate.proxy.HibernateProxy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

@SecurityCheck(WorkspaceReadFilter.RULE)
public class WorkspaceReadFilter extends FilterExpressionCheck<Workspace> {

    public static final String RULE = "workspace read filter";

    static final int GROUP_BATCH_SIZE = 500;
    static final int MAX_INLINED_IDS = 500;

    private final GroupService groupService;
    private final RbacService rbacService;
    private final ExecutorServiceScope executorServiceScope;
    private final TeamRepository teamRepository;
    private final ProjectAccessRepository projectAccessRepository;
    private final AccessRepository accessRepository;
    private final int maxInlinedIds;

    @Autowired
    public WorkspaceReadFilter(
            GroupService groupService,
            RbacService rbacService,
            ExecutorServiceScope executorServiceScope,
            TeamRepository teamRepository,
            ProjectAccessRepository projectAccessRepository,
            AccessRepository accessRepository) {
        this(groupService, rbacService, executorServiceScope, teamRepository,
                projectAccessRepository, accessRepository, MAX_INLINED_IDS);
    }

    public WorkspaceReadFilter(
            GroupService groupService,
            RbacService rbacService,
            ExecutorServiceScope executorServiceScope,
            TeamRepository teamRepository,
            ProjectAccessRepository projectAccessRepository,
            AccessRepository accessRepository,
            int maxInlinedIds) {
        this.groupService = groupService;
        this.rbacService = rbacService;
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
                try {
                    UUID wsId = UUID.fromString(claims.get("workspaceId").toString());
                    return new InPredicate(path(entityClass, requestScope, "id"), wsId);
                } catch (IllegalArgumentException e) {
                    return new FalsePredicate(path(entityClass, requestScope, "id"));
                }
            }
            // The executor daemon reads the workspace of the job its token names, and no other. It is decided
            // here, as a filter, and not by a check of its own next to this one in the read permission: any
            // check that needs the loaded row would stop Elide from paginating workspaces for everyone.
            if (tokenType == InternalTokenType.EXECUTOR_SERVICE) {
                return executorServiceScope.boundJob(claims)
                        .map(job -> job.getWorkspace())
                        .map(Workspace::getId)
                        .<FilterExpression>map(id -> new InPredicate(path(entityClass, requestScope, "id"), id))
                        .orElseGet(() -> new FalsePredicate(path(entityClass, requestScope, "id")));
            }
            // Every other internal token is in no team: this filter shows it nothing
            if (tokenType != InternalTokenType.NOT_INTERNAL) {
                return new FalsePredicate(path(entityClass, requestScope, "id"));
            }
        }

        Set<String> groups = groupService.getEffectiveGroups(requestScope.getUser());
        if (groups.isEmpty()) {
            return new FalsePredicate(path(entityClass, requestScope, "id"));
        }

        // Pre-resolve the caller's grants once per request so Elide filters workspace directly on indexed
        // columns instead of LEFT JOINing team, project_access, and access with SELECT DISTINCT / COUNT(DISTINCT).
        ResolvedWorkspaceAccess access = resolveAccessMemoized(groups);
        List<FilterExpression> branches = new ArrayList<>();

        if (access.fullOrgIds().size() + access.unassignedOrgIds().size() > maxInlinedIds) {
            branches.add(new AndFilterExpression(
                    new InPredicate(path(entityClass, requestScope, "organization.team.name"), groups.toArray()),
                    new OrFilterExpression(
                            new IsNullPredicate(path(entityClass, requestScope, "project.id")),
                            canManageWorkspace(entityClass, requestScope, "organization.team"))));
        } else {
            if (!access.fullOrgIds().isEmpty()) {
                branches.add(new InPredicate(
                        path(entityClass, requestScope, "organization.id"),
                        access.fullOrgIds().toArray()));
            }
            if (!access.unassignedOrgIds().isEmpty()) {
                branches.add(new AndFilterExpression(
                        new InPredicate(
                                path(entityClass, requestScope, "organization.id"),
                                access.unassignedOrgIds().toArray()),
                        new IsNullPredicate(path(entityClass, requestScope, "project.id"))));
            }
        }

        if (access.projectIds().size() > maxInlinedIds) {
            branches.add(new InPredicate(
                    path(entityClass, requestScope, "project.projectAccess.name"),
                    groups.toArray()));
        } else if (!access.projectIds().isEmpty()) {
            branches.add(new InPredicate(
                    path(entityClass, requestScope, "project.id"),
                    access.projectIds().toArray()));
        }

        if (access.workspaceIds().size() > maxInlinedIds) {
            branches.add(new InPredicate(
                    path(entityClass, requestScope, "access.name"),
                    groups.toArray()));
        } else if (!access.workspaceIds().isEmpty()) {
            branches.add(new InPredicate(
                    path(entityClass, requestScope, "id"),
                    access.workspaceIds().toArray()));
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
    public boolean applyPredicateToObject(
            Workspace workspace, FilterPredicate predicate, RequestScope requestScope) {
        if (requestScope.getUser() != null && requestScope.getUser().getPrincipal() instanceof JwtAuthenticationToken jwt) {
            Map<String, Object> claims = jwt.getTokenAttributes();
            InternalTokenType tokenType = InternalTokenClassifier.classify(claims);
            if (tokenType == InternalTokenType.WORKSPACE_EXECUTOR) {
                try {
                    UUID wsId = UUID.fromString(claims.get("workspaceId").toString());
                    return workspace.getId() != null && workspace.getId().equals(wsId);
                } catch (IllegalArgumentException e) {
                    return false;
                }
            }
            if (tokenType == InternalTokenType.EXECUTOR_SERVICE) {
                return executorServiceScope.coversWorkspace(claims, workspace);
            }
            if (tokenType != InternalTokenType.NOT_INTERNAL) {
                return false;
            }
        }

        Set<String> groups = groupService.getEffectiveGroups(requestScope.getUser());
        if (groups.isEmpty()) {
            return false;
        }

        UUID orgId = extractId(workspace.getOrganization(), () -> workspace.getOrganization().getId());
        UUID projectId = extractId(workspace.getProject(), () -> workspace.getProject().getId());
        UUID wsId = workspace.getId();

        ResolvedWorkspaceAccess access = resolveAccessMemoized(groups);
        if (orgId != null && access.fullOrgIds().contains(orgId)) {
            return true;
        }
        if (orgId != null && projectId == null && access.unassignedOrgIds().contains(orgId)) {
            return true;
        }
        if (projectId != null && access.projectIds().contains(projectId)) {
            return true;
        }
        if (wsId != null && access.workspaceIds().contains(wsId)) {
            return true;
        }

        // Fall back to already-initialized in-memory associations for unsaved/unit-test entities
        // without triggering lazy collection hydration on managed Hibernate proxies.
        return hasInitializedOrganizationAccess(workspace, groups)
                || hasInitializedProjectAccess(workspace, groups)
                || hasInitializedWorkspaceAccess(workspace, groups);
    }

    private ResolvedWorkspaceAccess resolveAccessMemoized(Set<String> groups) {
        Set<String> keyGroups = Set.copyOf(groups);
        return RequestScopedMemo.memoize(
                WorkspaceReadFilter.class.getName(),
                List.of(keyGroups),
                () -> resolveAccess(keyGroups));
    }

    private ResolvedWorkspaceAccess resolveAccess(Set<String> groups) {
        Set<UUID> fullOrgIds = new LinkedHashSet<>();
        Set<UUID> unassignedOrgIds = new LinkedHashSet<>();
        Set<UUID> projectIds = new LinkedHashSet<>();
        Set<UUID> workspaceIds = new LinkedHashSet<>();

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
                    if (orgId == null) {
                        continue;
                    }
                    if (rbacService.canManageWorkspace(team)) {
                        fullOrgIds.add(orgId);
                        unassignedOrgIds.remove(orgId);
                    } else if (!fullOrgIds.contains(orgId)) {
                        unassignedOrgIds.add(orgId);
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
            if (scope == null || scope.getProjectId() == null) {
                continue;
            }
            if (scope.getOrganizationId() != null && fullOrgIds.contains(scope.getOrganizationId())) {
                continue;
            }
            projectIds.add(scope.getProjectId());
        }

        for (WorkspaceAccessScope scope : workspaceScopes) {
            if (scope == null || scope.getWorkspaceId() == null) {
                continue;
            }
            UUID orgId = scope.getOrganizationId();
            UUID projectId = scope.getProjectId();
            if (orgId != null && fullOrgIds.contains(orgId)) {
                continue;
            }
            if (orgId != null && projectId == null && unassignedOrgIds.contains(orgId)) {
                continue;
            }
            if (projectId != null && projectIds.contains(projectId)) {
                continue;
            }
            workspaceIds.add(scope.getWorkspaceId());
        }

        return new ResolvedWorkspaceAccess(
                Collections.unmodifiableSet(fullOrgIds),
                Collections.unmodifiableSet(unassignedOrgIds),
                Collections.unmodifiableSet(projectIds),
                Collections.unmodifiableSet(workspaceIds));
    }

    private boolean hasInitializedOrganizationAccess(Workspace workspace, Set<String> groups) {
        if (workspace.getOrganization() == null || !Hibernate.isInitialized(workspace.getOrganization())) {
            return false;
        }
        List<Team> teams = workspace.getOrganization().getTeam();
        if (teams == null || !Hibernate.isInitialized(teams)) {
            return false;
        }
        return teams.stream().anyMatch(team ->
                groups.contains(team.getName())
                        && (workspace.getProject() == null || rbacService.canManageWorkspace(team)));
    }

    private boolean hasInitializedProjectAccess(Workspace workspace, Set<String> groups) {
        if (workspace.getProject() == null || !Hibernate.isInitialized(workspace.getProject())) {
            return false;
        }
        var accesses = workspace.getProject().getProjectAccess();
        if (accesses == null || !Hibernate.isInitialized(accesses)) {
            return false;
        }
        return accesses.stream().anyMatch(access -> groups.contains(access.getName()));
    }

    private boolean hasInitializedWorkspaceAccess(Workspace workspace, Set<String> groups) {
        var accesses = workspace.getAccess();
        if (accesses == null || !Hibernate.isInitialized(accesses)) {
            return false;
        }
        return accesses.stream().anyMatch(access -> groups.contains(access.getName()));
    }

    private static UUID extractId(Object entity, Supplier<UUID> idGetter) {
        if (entity == null) {
            return null;
        }
        if (entity instanceof HibernateProxy proxy) {
            Object identifier = proxy.getHibernateLazyInitializer().getIdentifier();
            return identifier instanceof UUID uuid ? uuid : null;
        }
        return idGetter.get();
    }

    private FilterExpression canManageWorkspace(Type<?> entityClass, RequestScope requestScope, String relation) {
        Path role = path(entityClass, requestScope, relation + ".role");
        FilterExpression customRole = new OrFilterExpression(
                new InInsensitivePredicate(role, "", "custom"),
                new IsNullPredicate(role));
        return new OrFilterExpression(
                new InInsensitivePredicate(role, "admin", "write"),
                new AndFilterExpression(
                        customRole,
                        // TruePredicate renders as "(1 = 1)" and ignores its path, so compare the column explicitly.
                        new InPredicate(path(entityClass, requestScope, relation + ".manageWorkspace"), true)));
    }

    private Path path(Type<?> entityClass, RequestScope requestScope, String field) {
        return new Path(entityClass, coreScope(requestScope).getDictionary(), field);
    }

    private record ResolvedWorkspaceAccess(
            Set<UUID> fullOrgIds,
            Set<UUID> unassignedOrgIds,
            Set<UUID> projectIds,
            Set<UUID> workspaceIds) {
    }
}
