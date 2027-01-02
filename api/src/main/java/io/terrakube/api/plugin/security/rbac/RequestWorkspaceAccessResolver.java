package io.terrakube.api.plugin.security.rbac;

import com.yahoo.elide.core.Path;
import com.yahoo.elide.core.filter.expression.AndFilterExpression;
import com.yahoo.elide.core.filter.expression.FilterExpression;
import com.yahoo.elide.core.filter.expression.OrFilterExpression;
import com.yahoo.elide.core.filter.predicates.FalsePredicate;
import com.yahoo.elide.core.filter.predicates.InInsensitivePredicate;
import com.yahoo.elide.core.filter.predicates.InPredicate;
import com.yahoo.elide.core.filter.predicates.IsNullPredicate;
import com.yahoo.elide.core.security.RequestScope;
import com.yahoo.elide.core.type.Type;
import io.terrakube.api.plugin.security.request.RequestScopedMemo;
import io.terrakube.api.repository.AccessRepository;
import io.terrakube.api.repository.AccessRepository.WorkspaceAccessGrant;
import io.terrakube.api.repository.ProjectAccessRepository;
import io.terrakube.api.repository.ProjectAccessRepository.ProjectAccessGrant;
import io.terrakube.api.repository.TeamRepository;
import io.terrakube.api.rs.team.Team;
import org.hibernate.Hibernate;
import org.hibernate.proxy.HibernateProxy;
import org.springframework.stereotype.Service;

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
 * Resolves a caller's effective {@code Team}, {@code ProjectAccess}, and {@code Access} grants once
 * per HTTP request under a single {@link RequestScopedMemo} namespace, shared across
 * {@code WorkspaceReadFilter}, {@code JobReadFilter}, {@code HistoryReadFilter}, and
 * {@code DexGroupServiceImpl}.
 */
@Service
public class RequestWorkspaceAccessResolver {

    public static final int GROUP_BATCH_SIZE = 500;
    public static final int MAX_INLINED_IDS = 500;
    public static final String MEMO_NAMESPACE = RequestWorkspaceAccessResolver.class.getName();

    private final TeamRepository teamRepository;
    private final ProjectAccessRepository projectAccessRepository;
    private final AccessRepository accessRepository;
    private final RbacService rbacService;

    public RequestWorkspaceAccessResolver(
            TeamRepository teamRepository,
            ProjectAccessRepository projectAccessRepository,
            AccessRepository accessRepository,
            RbacService rbacService) {
        this.teamRepository = teamRepository;
        this.projectAccessRepository = projectAccessRepository;
        this.accessRepository = accessRepository;
        this.rbacService = rbacService;
    }

    public static void invalidateCurrentRequest() {
        RequestScopedMemo.evict(MEMO_NAMESPACE);
    }

    public ResolvedAccessScope resolve(Set<String> groups) {
        if (groups == null || groups.isEmpty()) {
            return ResolvedAccessScope.EMPTY;
        }
        Set<String> keyGroups = Set.copyOf(groups);
        return RequestScopedMemo.memoize(
                MEMO_NAMESPACE,
                List.of(keyGroups),
                () -> loadGrants(keyGroups));
    }

    private ResolvedAccessScope loadGrants(Set<String> groups) {
        Set<UUID> fullOrgIds = new LinkedHashSet<>();
        Set<UUID> unassignedOrgIds = new LinkedHashSet<>();
        Set<UUID> allOrgIds = new LinkedHashSet<>();
        Set<UUID> stateOrgIds = new LinkedHashSet<>();

        Set<UUID> projectIds = new LinkedHashSet<>();
        Map<UUID, Set<UUID>> projectsByOrg = new LinkedHashMap<>();
        Set<UUID> stateProjectIds = new LinkedHashSet<>();
        Set<UUID> orgsWithProjectAccess = new LinkedHashSet<>();

        Set<UUID> workspaceIds = new LinkedHashSet<>();
        Map<UUID, Set<UUID>> workspacesByOrg = new LinkedHashMap<>();
        Set<UUID> stateWorkspaceIds = new LinkedHashSet<>();
        Set<UUID> orgsWithWorkspaceAccess = new LinkedHashSet<>();

        List<String> allGroupNames = List.copyOf(groups);
        // Pass 1: load all Team grants across batches before evaluating ProjectAccess/Access
        // so batch ordering above GROUP_BATCH_SIZE cannot leave redundant project/workspace entries.
        for (int from = 0; from < allGroupNames.size(); from += GROUP_BATCH_SIZE) {
            List<String> batch = allGroupNames.subList(from, Math.min(from + GROUP_BATCH_SIZE, allGroupNames.size()));
            List<Team> teams = teamRepository.findAllByNameInAndOrganizationDisabledFalse(batch);
            if (teams != null) {
                for (Team team : teams) {
                    if (team.getOrganization() == null) {
                        continue;
                    }
                    UUID orgId = extractId(team.getOrganization(), () -> team.getOrganization().getId());
                    if (orgId == null) {
                        continue;
                    }
                    allOrgIds.add(orgId);
                    if (rbacService.canManageWorkspace(team)) {
                        fullOrgIds.add(orgId);
                    } else {
                        unassignedOrgIds.add(orgId);
                    }
                    if (rbacService.canManageState(team)) {
                        stateOrgIds.add(orgId);
                    }
                }
            }
        }
        // Remove any orgs promoted to fullOrgIds in a later batch from unassignedOrgIds.
        unassignedOrgIds.removeAll(fullOrgIds);

        // Pass 2: load all ProjectAccess grants across batches.
        for (int from = 0; from < allGroupNames.size(); from += GROUP_BATCH_SIZE) {
            List<String> batch = allGroupNames.subList(from, Math.min(from + GROUP_BATCH_SIZE, allGroupNames.size()));
            List<ProjectAccessGrant> projectGrants = projectAccessRepository.findGrantsByNameIn(batch);
            if (projectGrants != null) {
                for (ProjectAccessGrant grant : projectGrants) {
                    UUID orgId = grant.getOrganizationId();
                    UUID projId = grant.getProjectId();
                    if (orgId == null || projId == null) {
                        continue;
                    }
                    orgsWithProjectAccess.add(orgId);
                    if (!fullOrgIds.contains(orgId)) {
                        projectIds.add(projId);
                    }
                    if (!allOrgIds.contains(orgId)) {
                        projectsByOrg.computeIfAbsent(orgId, ignored -> new LinkedHashSet<>()).add(projId);
                    }
                    if (!stateOrgIds.contains(orgId) && rbacService.canManageState(grant.getRole(), grant.isManageState())) {
                        stateProjectIds.add(projId);
                    }
                }
            }
        }

        // Pass 3: load all Access grants across batches.
        for (int from = 0; from < allGroupNames.size(); from += GROUP_BATCH_SIZE) {
            List<String> batch = allGroupNames.subList(from, Math.min(from + GROUP_BATCH_SIZE, allGroupNames.size()));
            List<WorkspaceAccessGrant> workspaceGrants = accessRepository.findGrantsByNameIn(batch);
            if (workspaceGrants != null) {
                for (WorkspaceAccessGrant grant : workspaceGrants) {
                    UUID orgId = grant.getOrganizationId();
                    UUID projId = grant.getProjectId();
                    UUID wsId = grant.getWorkspaceId();
                    if (orgId == null || wsId == null) {
                        continue;
                    }
                    orgsWithWorkspaceAccess.add(orgId);
                    boolean coveredByWorkspace = fullOrgIds.contains(orgId)
                            || (projId == null && unassignedOrgIds.contains(orgId))
                            || (projId != null && projectIds.contains(projId));
                    if (!coveredByWorkspace) {
                        workspaceIds.add(wsId);
                    }
                    boolean coveredByJob = allOrgIds.contains(orgId)
                            || (projId != null && projectsByOrg.getOrDefault(orgId, Set.of()).contains(projId));
                    if (!coveredByJob) {
                        workspacesByOrg.computeIfAbsent(orgId, ignored -> new LinkedHashSet<>()).add(wsId);
                    }
                    boolean coveredByState = stateOrgIds.contains(orgId)
                            || (projId != null && stateProjectIds.contains(projId));
                    if (!coveredByState && rbacService.canManageState(grant.getRole(), grant.isManageState())) {
                        stateWorkspaceIds.add(wsId);
                    }
                }
            }
        }

        Map<UUID, Set<UUID>> immutableProjectsByOrg = freezeNested(projectsByOrg);
        Map<UUID, Set<UUID>> immutableWorkspacesByOrg = freezeNested(workspacesByOrg);
        return new ResolvedAccessScope(
                Collections.unmodifiableSet(fullOrgIds),
                Collections.unmodifiableSet(unassignedOrgIds),
                Collections.unmodifiableSet(allOrgIds),
                Collections.unmodifiableSet(stateOrgIds),
                Collections.unmodifiableSet(projectIds),
                immutableProjectsByOrg,
                Collections.unmodifiableSet(stateProjectIds),
                Collections.unmodifiableSet(workspaceIds),
                immutableWorkspacesByOrg,
                Collections.unmodifiableSet(stateWorkspaceIds),
                Collections.unmodifiableSet(orgsWithProjectAccess),
                Collections.unmodifiableSet(orgsWithWorkspaceAccess));
    }

    private static Map<UUID, Set<UUID>> freezeNested(Map<UUID, Set<UUID>> source) {
        Map<UUID, Set<UUID>> copy = new LinkedHashMap<>();
        for (Map.Entry<UUID, Set<UUID>> entry : source.entrySet()) {
            copy.put(entry.getKey(), Collections.unmodifiableSet(entry.getValue()));
        }
        return Collections.unmodifiableMap(copy);
    }

    public static FilterExpression orAll(List<FilterExpression> expressions, Path fallbackPath) {
        if (expressions.isEmpty()) {
            return new FalsePredicate(fallbackPath);
        }
        FilterExpression current = expressions.getFirst();
        for (int i = 1; i < expressions.size(); i++) {
            current = new OrFilterExpression(current, expressions.get(i));
        }
        return current;
    }

    public static FilterExpression chunkedInGroups(Path path, Set<String> groups) {
        if (groups == null || groups.isEmpty()) {
            return new FalsePredicate(path);
        }
        List<String> names = List.copyOf(groups);
        List<FilterExpression> chunks = new ArrayList<>();
        for (int from = 0; from < names.size(); from += GROUP_BATCH_SIZE) {
            List<String> batch = names.subList(from, Math.min(from + GROUP_BATCH_SIZE, names.size()));
            chunks.add(new InPredicate(path, batch.toArray()));
        }
        return orAll(chunks, path);
    }

    /**
     * Builds a filter expression matching {@code RbacV2Service} role-over-flag precedence:
     * {@code role IN ('admin','write')} OR {@code ((role IS NULL OR role IN ('','custom')) AND <flagField> = true)}.
     */
    public static FilterExpression roleOrCustomFlagExpr(
            Type<?> entityClass, RequestScope requestScope, String prefix, Set<String> groups, String flagField) {
        FilterExpression member = chunkedInGroups(fieldPath(entityClass, requestScope, prefix + ".name"), groups);
        FilterExpression roleAdminWrite = new InInsensitivePredicate(
                fieldPath(entityClass, requestScope, prefix + ".role"), "admin", "write");
        FilterExpression customFlag = new AndFilterExpression(
                new OrFilterExpression(
                        new IsNullPredicate(fieldPath(entityClass, requestScope, prefix + ".role")),
                        new InInsensitivePredicate(
                                fieldPath(entityClass, requestScope, prefix + ".role"), "custom", "")),
                new InPredicate(fieldPath(entityClass, requestScope, prefix + "." + flagField), true));
        return new AndFilterExpression(member, new OrFilterExpression(roleAdminWrite, customFlag));
    }

    public static UUID extractId(Object entity, Supplier<UUID> getter) {
        if (entity == null) {
            return null;
        }
        if (entity instanceof HibernateProxy proxy) {
            Object id = proxy.getHibernateLazyInitializer().getIdentifier();
            return id instanceof UUID uuid ? uuid : null;
        }
        return Hibernate.isInitialized(entity) ? getter.get() : null;
    }

    public static UUID parseUuid(Object raw) {
        if (raw == null) {
            return null;
        }
        try {
            return UUID.fromString(raw.toString().trim());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    public static Integer parseInt(Object raw) {
        if (raw == null) {
            return null;
        }
        try {
            return Integer.parseInt(raw.toString().trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static com.yahoo.elide.core.RequestScope coreScope(com.yahoo.elide.core.security.RequestScope requestScope) {
        return (com.yahoo.elide.core.RequestScope) requestScope;
    }

    public static Path fieldPath(Type<?> entityClass, com.yahoo.elide.core.security.RequestScope requestScope, String field) {
        return new Path(entityClass, coreScope(requestScope).getDictionary(), field);
    }

    public record ResolvedAccessScope(
            Set<UUID> fullOrgIds,
            Set<UUID> unassignedOrgIds,
            Set<UUID> allOrgIds,
            Set<UUID> stateOrgIds,
            Set<UUID> projectIds,
            Map<UUID, Set<UUID>> projectsByOrg,
            Set<UUID> stateProjectIds,
            Set<UUID> workspaceIds,
            Map<UUID, Set<UUID>> workspacesByOrg,
            Set<UUID> stateWorkspaceIds,
            Set<UUID> orgsWithProjectAccess,
            Set<UUID> orgsWithWorkspaceAccess) {

        public static final ResolvedAccessScope EMPTY = new ResolvedAccessScope(
                Set.of(), Set.of(), Set.of(), Set.of(),
                Set.of(), Map.of(), Set.of(),
                Set.of(), Map.of(), Set.of(),
                Set.of(), Set.of());

        public boolean isEmpty() {
            return fullOrgIds.isEmpty() && unassignedOrgIds.isEmpty() && allOrgIds.isEmpty()
                    && stateOrgIds.isEmpty() && projectIds.isEmpty() && projectsByOrg.isEmpty()
                    && stateProjectIds.isEmpty() && workspaceIds.isEmpty() && workspacesByOrg.isEmpty()
                    && stateWorkspaceIds.isEmpty() && orgsWithProjectAccess.isEmpty() && orgsWithWorkspaceAccess.isEmpty();
        }
    }
}
