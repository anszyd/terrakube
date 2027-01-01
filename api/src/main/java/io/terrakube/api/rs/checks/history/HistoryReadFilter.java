package io.terrakube.api.rs.checks.history;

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
import io.terrakube.api.repository.AccessRepository.WorkspaceStateGrant;
import io.terrakube.api.repository.ProjectAccessRepository;
import io.terrakube.api.repository.ProjectAccessRepository.ProjectStateGrant;
import io.terrakube.api.repository.TeamRepository;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.project.access.ProjectAccess;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.workspace.Workspace;
import io.terrakube.api.rs.workspace.access.Access;
import io.terrakube.api.rs.workspace.history.History;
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

/**
 * Filter-expression counterpart to {@code TeamReadHistory} and {@code ExecutorReadHistory} so Elide
 * can paginate and sort {@link History} server-side (e.g. {@code page[size]=1&sort=-createdDate}).
 */
@SecurityCheck(HistoryReadFilter.RULE)
public class HistoryReadFilter extends FilterExpressionCheck<History> {

    public static final String RULE = "history read filter";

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
    public HistoryReadFilter(
            GroupService groupService,
            RbacService rbacService,
            ExecutorServiceScope executorServiceScope,
            TeamRepository teamRepository,
            ProjectAccessRepository projectAccessRepository,
            AccessRepository accessRepository) {
        this(groupService, rbacService, executorServiceScope, teamRepository, projectAccessRepository, accessRepository, MAX_INLINED_IDS);
    }

    public HistoryReadFilter(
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
        if (requestScope.getUser() == null || !(requestScope.getUser().getPrincipal() instanceof JwtAuthenticationToken jwt)) {
            return new FalsePredicate(path(entityClass, requestScope, "id"));
        }
        Map<String, Object> claims = jwt.getTokenAttributes();
        InternalTokenType tokenType = InternalTokenClassifier.classify(claims);
        if (tokenType == InternalTokenType.WORKSPACE_EXECUTOR) {
            UUID wsId = parseUuid(claims.get("workspaceId"));
            return wsId != null
                    ? new InPredicate(path(entityClass, requestScope, "workspace.id"), wsId)
                    : new FalsePredicate(path(entityClass, requestScope, "id"));
        }
        // Decided here as a filter (not via OperationCheck "user is an executor service") so Elide
        // keeps server-side pagination enabled on History for all callers (same pattern as WorkspaceReadFilter).
        if (tokenType == InternalTokenType.EXECUTOR_SERVICE) {
            return executorServiceScope.boundJob(claims)
                    .map(Job::getWorkspace)
                    .map(Workspace::getId)
                    .<FilterExpression>map(id -> new InPredicate(path(entityClass, requestScope, "workspace.id"), id))
                    .orElseGet(() -> new FalsePredicate(path(entityClass, requestScope, "id")));
        }
        if (tokenType != InternalTokenType.NOT_INTERNAL || "TerrakubeInternal".equals(claims.get("iss"))) {
            return new FalsePredicate(path(entityClass, requestScope, "id"));
        }

        Set<String> groups = groupService.getEffectiveGroups(requestScope.getUser());
        if (groups.isEmpty()) {
            return new FalsePredicate(path(entityClass, requestScope, "id"));
        }

        ResolvedHistoryAccess access = resolveAccessMemoized(groups);
        List<FilterExpression> branches = new ArrayList<>();

        if (access.orgIds().size() > maxInlinedIds) {
            branches.add(new AndFilterExpression(
                    new InPredicate(path(entityClass, requestScope, "workspace.organization.team.name"), groups.toArray()),
                    canManageStateExpr(entityClass, requestScope, "workspace.organization.team")));
        } else if (!access.orgIds().isEmpty()) {
            branches.add(new InPredicate(
                    path(entityClass, requestScope, "workspace.organization.id"),
                    access.orgIds().toArray()));
        }

        if (access.projectIds().size() > maxInlinedIds) {
            branches.add(new AndFilterExpression(
                    new InPredicate(path(entityClass, requestScope, "workspace.project.projectAccess.name"), groups.toArray()),
                    canManageStateExpr(entityClass, requestScope, "workspace.project.projectAccess")));
        } else if (!access.projectIds().isEmpty()) {
            branches.add(new InPredicate(
                    path(entityClass, requestScope, "workspace.project.id"),
                    access.projectIds().toArray()));
        }

        if (access.workspaceIds().size() > maxInlinedIds) {
            branches.add(new AndFilterExpression(
                    new InPredicate(path(entityClass, requestScope, "workspace.access.name"), groups.toArray()),
                    canManageStateExpr(entityClass, requestScope, "workspace.access")));
        } else if (!access.workspaceIds().isEmpty()) {
            branches.add(new InPredicate(
                    path(entityClass, requestScope, "workspace.id"),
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
    public boolean applyPredicateToObject(History history, FilterPredicate predicate, RequestScope requestScope) {
        if (history == null || requestScope.getUser() == null
                || !(requestScope.getUser().getPrincipal() instanceof JwtAuthenticationToken jwt)) {
            return false;
        }
        Map<String, Object> claims = jwt.getTokenAttributes();
        InternalTokenType tokenType = InternalTokenClassifier.classify(claims);
        if (tokenType == InternalTokenType.WORKSPACE_EXECUTOR) {
            UUID wsId = parseUuid(claims.get("workspaceId"));
            UUID histWsId = history.getWorkspace() != null
                    ? extractId(history.getWorkspace(), () -> history.getWorkspace().getId())
                    : null;
            return wsId != null && wsId.equals(histWsId);
        }
        if (tokenType == InternalTokenType.EXECUTOR_SERVICE) {
            return executorServiceScope.coversWorkspace(claims, history.getWorkspace());
        }
        if (tokenType != InternalTokenType.NOT_INTERNAL || "TerrakubeInternal".equals(claims.get("iss"))) {
            return false;
        }

        if (history.getWorkspace() == null || history.getWorkspace().getOrganization() == null) {
            return false;
        }
        Set<String> groups = groupService.getEffectiveGroups(requestScope.getUser());
        if (groups.isEmpty()) {
            return false;
        }

        UUID orgId = extractId(history.getWorkspace().getOrganization(), () -> history.getWorkspace().getOrganization().getId());
        UUID projectId = extractId(history.getWorkspace().getProject(), () -> history.getWorkspace().getProject().getId());
        UUID wsId = extractId(history.getWorkspace(), () -> history.getWorkspace().getId());

        ResolvedHistoryAccess access = resolveAccessMemoized(groups);
        if (orgId != null && access.orgIds().contains(orgId)) {
            return true;
        }
        if (projectId != null && access.projectIds().contains(projectId)) {
            return true;
        }
        if (wsId != null && access.workspaceIds().contains(wsId)) {
            return true;
        }

        return hasInitializedStateAccess(history, groups);
    }

    private ResolvedHistoryAccess resolveAccessMemoized(Set<String> groups) {
        Set<String> keyGroups = Set.copyOf(groups);
        return RequestScopedMemo.memoize(
                HistoryReadFilter.class.getName(),
                List.of(keyGroups),
                () -> resolveAccess(keyGroups));
    }

    private ResolvedHistoryAccess resolveAccess(Set<String> groups) {
        Set<UUID> orgIds = new LinkedHashSet<>();
        Set<UUID> projectIds = new LinkedHashSet<>();
        Set<UUID> workspaceIds = new LinkedHashSet<>();

        List<String> names = List.copyOf(groups);
        List<ProjectStateGrant> projectGrants = new ArrayList<>();
        List<WorkspaceStateGrant> workspaceGrants = new ArrayList<>();

        for (int start = 0; start < names.size(); start += GROUP_BATCH_SIZE) {
            List<String> chunk = names.subList(start, Math.min(names.size(), start + GROUP_BATCH_SIZE));
            List<Team> teams = teamRepository.findAllByNameInAndOrganizationDisabledFalse(chunk);
            if (teams != null) {
                for (Team team : teams) {
                    if (team == null || team.getOrganization() == null || !groups.contains(team.getName())) {
                        continue;
                    }
                    if (!rbacService.canManageState(team)) {
                        continue;
                    }
                    UUID orgId = extractId(team.getOrganization(), () -> team.getOrganization().getId());
                    if (orgId != null) {
                        orgIds.add(orgId);
                    }
                }
            }
            List<ProjectStateGrant> pg = projectAccessRepository.findStateGrantsByNameIn(chunk);
            if (pg != null) {
                projectGrants.addAll(pg);
            }
            List<WorkspaceStateGrant> wg = accessRepository.findStateGrantsByNameIn(chunk);
            if (wg != null) {
                workspaceGrants.addAll(wg);
            }
        }

        for (ProjectStateGrant grant : projectGrants) {
            if (grant == null || grant.getProjectId() == null) {
                continue;
            }
            if (grant.getOrganizationId() != null && orgIds.contains(grant.getOrganizationId())) {
                continue;
            }
            ProjectAccess probe = new ProjectAccess();
            probe.setRole(grant.getRole());
            probe.setManageState(grant.isManageState());
            if (rbacService.canManageState(probe)) {
                projectIds.add(grant.getProjectId());
            }
        }

        for (WorkspaceStateGrant grant : workspaceGrants) {
            if (grant == null || grant.getWorkspaceId() == null) {
                continue;
            }
            if (grant.getOrganizationId() != null && orgIds.contains(grant.getOrganizationId())) {
                continue;
            }
            if (grant.getProjectId() != null && projectIds.contains(grant.getProjectId())) {
                continue;
            }
            Access probe = new Access();
            probe.setRole(grant.getRole());
            probe.setManageState(grant.isManageState());
            if (rbacService.canManageState(probe)) {
                workspaceIds.add(grant.getWorkspaceId());
            }
        }

        return new ResolvedHistoryAccess(
                Collections.unmodifiableSet(orgIds),
                Collections.unmodifiableSet(projectIds),
                Collections.unmodifiableSet(workspaceIds));
    }

    private boolean hasInitializedStateAccess(History history, Set<String> groups) {
        if (!Hibernate.isInitialized(history.getWorkspace())) {
            return false;
        }
        var ws = history.getWorkspace();
        if (ws.getOrganization() != null && Hibernate.isInitialized(ws.getOrganization())
                && ws.getOrganization().getTeam() != null && Hibernate.isInitialized(ws.getOrganization().getTeam())
                && ws.getOrganization().getTeam().stream().anyMatch(t -> groups.contains(t.getName()) && rbacService.canManageState(t))) {
            return true;
        }
        if (ws.getAccess() != null && Hibernate.isInitialized(ws.getAccess())
                && ws.getAccess().stream().anyMatch(a -> groups.contains(a.getName()) && rbacService.canManageState(a))) {
            return true;
        }
        return ws.getProject() != null && Hibernate.isInitialized(ws.getProject())
                && ws.getProject().getProjectAccess() != null && Hibernate.isInitialized(ws.getProject().getProjectAccess())
                && ws.getProject().getProjectAccess().stream().anyMatch(a -> groups.contains(a.getName()) && rbacService.canManageState(a));
    }

    private FilterExpression canManageStateExpr(Type<?> entityClass, RequestScope requestScope, String relation) {
        Path role = path(entityClass, requestScope, relation + ".role");
        FilterExpression customRole = new OrFilterExpression(
                new InInsensitivePredicate(role, "", "custom"),
                new IsNullPredicate(role));
        return new OrFilterExpression(
                new InInsensitivePredicate(role, "admin", "write"),
                new AndFilterExpression(
                        customRole,
                        new InPredicate(path(entityClass, requestScope, relation + ".manageState"), true)));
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

    private Path path(Type<?> entityClass, RequestScope requestScope, String field) {
        return new Path(entityClass, coreScope(requestScope).getDictionary(), field);
    }

    private record ResolvedHistoryAccess(
            Set<UUID> orgIds,
            Set<UUID> projectIds,
            Set<UUID> workspaceIds) {
    }
}
