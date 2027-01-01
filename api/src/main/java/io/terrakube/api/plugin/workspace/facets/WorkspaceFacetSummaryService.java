package io.terrakube.api.plugin.workspace.facets;

import com.yahoo.elide.core.security.User;
import io.terrakube.api.plugin.security.groups.GroupService;
import io.terrakube.api.plugin.security.rbac.RbacService;
import io.terrakube.api.plugin.security.token.InternalTokenClassifier;
import io.terrakube.api.plugin.security.token.InternalTokenType;
import io.terrakube.api.plugin.security.user.AuthenticatedUser;
import io.terrakube.api.repository.OrganizationRepository;
import io.terrakube.api.repository.ProjectRepository;
import io.terrakube.api.repository.TeamRepository;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.job.JobStatus;
import io.terrakube.api.rs.policy.PolicyComplianceStatus;
import io.terrakube.api.rs.project.Project;
import io.terrakube.api.rs.project.access.ProjectAccess;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.workspace.Workspace;
import io.terrakube.api.rs.workspace.access.Access;
import io.terrakube.api.rs.workspace.tag.WorkspaceTag;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Tuple;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Join;
import jakarta.persistence.criteria.JoinType;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import jakarta.persistence.criteria.Subquery;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class WorkspaceFacetSummaryService {

    private static final String UNASSIGNED_KEY = "__unassigned__";
    private static final List<String> STATUS_KEYS = List.of(
            "waitingApproval", "failed", "pending", "queue", "running", "completed", "rejected", "NeverExecuted");
    private static final List<String> POLICY_KEYS = List.of("COMPLIANT", "NON_COMPLIANT", "EXEMPTED", "UNKNOWN");
    private static final List<String> DRIFT_KEYS = List.of("drifted", "clean", "enabled", "auto_paused");

    private final EntityManager entityManager;
    private final OrganizationRepository organizationRepository;
    private final ProjectRepository projectRepository;
    private final TeamRepository teamRepository;
    private final AuthenticatedUser authenticatedUser;
    private final GroupService groupService;
    private final RbacService rbacService;

    public record FacetQuery(
            String projectId, String search, String status, String policyStatus,
            boolean drift, String driftStatus, boolean pricedOnly, List<String> tagFilters) {
    }

    private record AccessScope(
            UUID organizationId, boolean superUser, Set<String> groups,
            boolean hasOrgTeam, boolean canManageAllWorkspacesInOrg) {
    }

    private enum OmittedFacet {
        NONE, STATUS, POLICY, DRIFT
    }

    @Transactional(readOnly = true)
    public WorkspaceFacetSummaryResponse getFacetSummary(
            String organizationIdRaw, FacetQuery query, Authentication authentication) {
        if (authentication == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required");
        }
        if (authentication instanceof JwtAuthenticationToken jwt) {
            InternalTokenType tokenType = InternalTokenClassifier.classify(jwt.getTokenAttributes());
            if (tokenType != InternalTokenType.NOT_INTERNAL) {
                log.warn("Rejected internal token {} for organization workspace facets", tokenType);
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Internal tokens cannot access workspace facets");
            }
        }

        UUID organizationId = parseUuid(organizationIdRaw, "organizationId");
        boolean unassignedOnly = UNASSIGNED_KEY.equals(trimToNull(query.projectId()));
        UUID projectId = (!unassignedOnly && trimToNull(query.projectId()) != null)
                ? parseUuid(query.projectId(), "projectId") : null;

        Organization organization = organizationRepository.findById(organizationId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found"));
        Project project = projectId == null ? null : projectRepository.findById(projectId)
                .filter(p -> p.getOrganization() != null && organizationId.equals(p.getOrganization().getId()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Project not found"));

        AccessScope scope = resolveAccessScope(organization, authentication);
        if (project != null && !scope.superUser() && !scope.canManageAllWorkspacesInOrg()) {
            boolean direct = project.getProjectAccess() != null
                    && project.getProjectAccess().stream().anyMatch(pa -> scope.groups().contains(pa.getName()));
            if (!direct && countMatchingWorkspaces(scope, projectId, false, query, OmittedFacet.NONE) == 0) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Project not found");
            }
        }

        boolean crossFiltered = isActiveFilter(query.status()) || isActiveFilter(query.policyStatus())
                || query.drift() || isActiveFilter(query.driftStatus());

        Map<String, Long> statusCounts = initCounts(STATUS_KEYS);
        Map<String, Long> policyCounts = initCounts(POLICY_KEYS);
        Map<String, Long> driftCounts = initCounts(DRIFT_KEYS);

        if (!crossFiltered) {
            // Fast path: 1 GROUP BY query + 1 waitingApproval count query = 2 SQL queries total.
            List<Tuple> rows = queryGroupedFacets(scope, projectId, unassignedOnly, query, OmittedFacet.NONE);
            accumulate(rows, statusCounts, policyCounts, driftCounts);
        } else {
            // Cross-filtered path: each dimension omits its own filter for exact GraphQL facet parity.
            accumulate(queryGroupedFacets(scope, projectId, unassignedOnly, query, OmittedFacet.STATUS), statusCounts, null, null);
            accumulate(queryGroupedFacets(scope, projectId, unassignedOnly, query, OmittedFacet.POLICY), null, policyCounts, null);
            accumulate(queryGroupedFacets(scope, projectId, unassignedOnly, query, OmittedFacet.DRIFT), null, null, driftCounts);
        }
        statusCounts.put("waitingApproval", countWaitingApproval(scope, projectId, unassignedOnly, query));
        statusCounts.put("drifted", driftCounts.getOrDefault("drifted", 0L));

        return new WorkspaceFacetSummaryResponse(organizationId.toString(), statusCounts, policyCounts, driftCounts);
    }

    private AccessScope resolveAccessScope(Organization organization, Authentication authentication) {
        User elideUser = new User(authentication);
        boolean superUser = authenticatedUser.isSuperUser(elideUser);
        Set<String> resolved = superUser ? Set.of() : groupService.getEffectiveGroups(elideUser);
        Set<String> groups = resolved != null ? resolved : Set.of();
        boolean hasOrgTeam = false;
        boolean canManageAll = false;
        if (!superUser) {
            if (groups.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found");
            }
            List<Team> teams = teamRepository.findAllByOrganizationIdAndNameIn(organization.getId(), List.copyOf(groups));
            hasOrgTeam = !teams.isEmpty();
            canManageAll = teams.stream().anyMatch(rbacService::canManageWorkspace);
            if (!hasOrgTeam && !groupService.isMemberWithProjectAccess(elideUser, organization)
                    && !groupService.isMemberWithLimitedAccessV2(elideUser, organization)) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found");
            }
        }
        return new AccessScope(organization.getId(), superUser, groups, hasOrgTeam, canManageAll);
    }

    private long countMatchingWorkspaces(
            AccessScope scope, UUID projectId, boolean unassignedOnly, FacetQuery query, OmittedFacet omit) {
        CriteriaBuilder cb = entityManager.getCriteriaBuilder();
        CriteriaQuery<Long> cq = cb.createQuery(Long.class);
        Root<Workspace> w = cq.from(Workspace.class);
        Join<Workspace, Project> p = w.join("project", JoinType.LEFT);
        cq.select(cb.count(w.get("id")));
        cq.where(buildPredicates(cb, cq, w, p, scope, projectId, unassignedOnly, query, omit).toArray(Predicate[]::new));
        return entityManager.createQuery(cq).getSingleResult();
    }

    private List<Tuple> queryGroupedFacets(
            AccessScope scope, UUID projectId, boolean unassignedOnly, FacetQuery query, OmittedFacet omit) {
        CriteriaBuilder cb = entityManager.getCriteriaBuilder();
        CriteriaQuery<Tuple> cq = cb.createTupleQuery();
        Root<Workspace> w = cq.from(Workspace.class);
        Join<Workspace, Project> p = w.join("project", JoinType.LEFT);
        cq.multiselect(w.get("lastJobStatus"), w.get("policyComplianceStatus"), w.get("driftStatus"),
                w.get("driftDetectionEnabled"), w.get("driftAutoPaused"), cb.count(w.get("id")));
        cq.where(buildPredicates(cb, cq, w, p, scope, projectId, unassignedOnly, query, omit).toArray(Predicate[]::new));
        cq.groupBy(w.get("lastJobStatus"), w.get("policyComplianceStatus"), w.get("driftStatus"),
                w.get("driftDetectionEnabled"), w.get("driftAutoPaused"));
        return entityManager.createQuery(cq).getResultList();
    }

    private long countWaitingApproval(AccessScope scope, UUID projectId, boolean unassignedOnly, FacetQuery query) {
        CriteriaBuilder cb = entityManager.getCriteriaBuilder();
        CriteriaQuery<Long> cq = cb.createQuery(Long.class);
        Root<Workspace> w = cq.from(Workspace.class);
        Join<Workspace, Project> p = w.join("project", JoinType.LEFT);
        List<Predicate> predicates = buildPredicates(cb, cq, w, p, scope, projectId, unassignedOnly, query, OmittedFacet.STATUS);
        predicates.add(waitingApprovalPredicate(cb, cq, w));
        cq.select(cb.count(w.get("id"))).where(predicates.toArray(Predicate[]::new));
        return entityManager.createQuery(cq).getSingleResult();
    }

    private static Predicate waitingApprovalPredicate(CriteriaBuilder cb, CriteriaQuery<?> cq, Root<Workspace> w) {
        Subquery<Integer> waitingJob = cq.subquery(Integer.class);
        Root<Job> j = waitingJob.from(Job.class);
        waitingJob.select(cb.literal(1)).where(
                cb.equal(j.get("workspace"), w), cb.equal(j.get("status"), JobStatus.waitingApproval));
        return cb.or(cb.equal(w.get("lastJobStatus"), JobStatus.waitingApproval), cb.exists(waitingJob));
    }

    private List<Predicate> buildPredicates(
            CriteriaBuilder cb, CriteriaQuery<?> cq, Root<Workspace> w, Join<Workspace, Project> p,
            AccessScope scope, UUID projectId, boolean unassignedOnly, FacetQuery query, OmittedFacet omit) {
        List<Predicate> predicates = new ArrayList<>();
        predicates.add(cb.equal(w.get("organization").get("id"), scope.organizationId()));

        if (!scope.superUser()) {
            List<Predicate> access = new ArrayList<>();
            if (scope.hasOrgTeam()) {
                access.add(scope.canManageAllWorkspacesInOrg() ? cb.conjunction() : cb.isNull(p));
            }
            if (!scope.groups().isEmpty()) {
                Subquery<Integer> projectSub = cq.subquery(Integer.class);
                Root<ProjectAccess> pa = projectSub.from(ProjectAccess.class);
                projectSub.select(cb.literal(1)).where(cb.equal(pa.get("project"), p), pa.get("name").in(scope.groups()));
                access.add(cb.and(cb.isNotNull(p), cb.exists(projectSub)));

                Subquery<Integer> wsSub = cq.subquery(Integer.class);
                Root<Access> a = wsSub.from(Access.class);
                wsSub.select(cb.literal(1)).where(cb.equal(a.get("workspace"), w), a.get("name").in(scope.groups()));
                access.add(cb.exists(wsSub));
            }
            predicates.add(access.isEmpty() ? cb.disjunction() : cb.or(access.toArray(Predicate[]::new)));
        }

        if (unassignedOnly) {
            predicates.add(cb.isNull(p));
        } else if (projectId != null) {
            predicates.add(cb.equal(p.get("id"), projectId));
        }

        String search = trimToNull(query.search());
        if (search != null) {
            String escaped = "%" + search.toLowerCase(Locale.ROOT).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
            predicates.add(cb.or(
                    cb.like(cb.lower(cb.coalesce(w.get("name"), "")), escaped, '\\'),
                    cb.like(cb.lower(cb.coalesce(w.get("description"), "")), escaped, '\\')));
        }
        if (query.pricedOnly()) {
            predicates.add(cb.isNotNull(w.get("currentMonthlyCost")));
        }

        for (String rawTag : query.tagFilters()) {
            String trimmed = trimToNull(rawTag);
            if (trimmed == null) continue;
            int eq = trimmed.indexOf('=');
            String tagId = eq >= 0 ? trimmed.substring(0, eq) : trimmed;
            String value = eq >= 0 ? trimmed.substring(eq + 1) : null;
            Subquery<Integer> tagSub = cq.subquery(Integer.class);
            Root<WorkspaceTag> wt = tagSub.from(WorkspaceTag.class);
            List<Predicate> tagPreds = new ArrayList<>(List.of(cb.equal(wt.get("workspace"), w), cb.equal(wt.get("tagId"), tagId)));
            if (value != null && !value.isEmpty()) tagPreds.add(cb.equal(wt.get("value"), value));
            predicates.add(cb.exists(tagSub.select(cb.literal(1)).where(tagPreds.toArray(Predicate[]::new))));
        }

        if (omit != OmittedFacet.STATUS && isActiveFilter(query.status())) {
            String status = query.status().trim();
            if ("NeverExecuted".equals(status)) {
                predicates.add(cb.or(cb.isNull(w.get("lastJobStatus")), cb.equal(w.get("lastJobStatus"), JobStatus.NeverExecuted)));
            } else if ("waitingApproval".equals(status)) {
                predicates.add(waitingApprovalPredicate(cb, cq, w));
            } else {
                predicates.add(cb.equal(w.get("lastJobStatus"), parseEnum(JobStatus.class, status, "status")));
            }
        }
        if (omit != OmittedFacet.POLICY && isActiveFilter(query.policyStatus())) {
            String policy = query.policyStatus().trim();
            predicates.add("UNKNOWN".equals(policy)
                    ? cb.or(cb.isNull(w.get("policyComplianceStatus")), cb.equal(w.get("policyComplianceStatus"), PolicyComplianceStatus.UNKNOWN))
                    : cb.equal(w.get("policyComplianceStatus"), parseEnum(PolicyComplianceStatus.class, policy, "policyStatus")));
        }
        if (omit != OmittedFacet.DRIFT) {
            if (query.drift()) predicates.add(cb.equal(w.get("driftStatus"), "drifted"));
            if (isActiveFilter(query.driftStatus())) {
                switch (query.driftStatus().trim()) {
                    case "drifted" -> predicates.add(cb.equal(w.get("driftStatus"), "drifted"));
                    case "clean" -> predicates.add(cb.equal(w.get("driftStatus"), "clean"));
                    case "enabled" -> predicates.add(cb.isTrue(w.get("driftDetectionEnabled")));
                    case "auto_paused" -> predicates.add(cb.isTrue(w.get("driftAutoPaused")));
                    default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid driftStatus");
                }
            }
        }
        return predicates;
    }

    private static void accumulate(
            List<Tuple> rows, Map<String, Long> statusCounts, Map<String, Long> policyCounts, Map<String, Long> driftCounts) {
        long all = 0L;
        for (Tuple row : rows) {
            long cnt = ((Number) row.get(5)).longValue();
            all += cnt;
            if (statusCounts != null) {
                JobStatus status = (JobStatus) row.get(0);
                String key = status == null ? "NeverExecuted" : status.name();
                if (statusCounts.containsKey(key) && !"waitingApproval".equals(key)) statusCounts.merge(key, cnt, Long::sum);
            }
            if (policyCounts != null) {
                PolicyComplianceStatus policy = (PolicyComplianceStatus) row.get(1);
                String key = policy == null ? "UNKNOWN" : policy.name();
                if (policyCounts.containsKey(key)) policyCounts.merge(key, cnt, Long::sum);
            }
            if (driftCounts != null) {
                String drift = (String) row.get(2);
                if ("drifted".equals(drift) || "clean".equals(drift)) driftCounts.merge(drift, cnt, Long::sum);
                if (Boolean.TRUE.equals(row.get(3))) driftCounts.merge("enabled", cnt, Long::sum);
                if (Boolean.TRUE.equals(row.get(4))) driftCounts.merge("auto_paused", cnt, Long::sum);
            }
        }
        if (statusCounts != null) statusCounts.put("All", all);
        if (policyCounts != null) policyCounts.put("All", all);
        if (driftCounts != null) driftCounts.put("All", all);
    }

    private static Map<String, Long> initCounts(List<String> keys) {
        Map<String, Long> map = new LinkedHashMap<>();
        map.put("All", 0L);
        keys.forEach(k -> map.put(k, 0L));
        return map;
    }

    private static boolean isActiveFilter(String value) {
        String trimmed = trimToNull(value);
        return trimmed != null && !"All".equals(trimmed);
    }

    private static String trimToNull(String raw) {
        if (raw == null) return null;
        String trimmed = raw.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static <E extends Enum<E>> E parseEnum(Class<E> type, String raw, String fieldName) {
        try {
            return Enum.valueOf(type, raw);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid " + fieldName);
        }
    }

    private static UUID parseUuid(String raw, String fieldName) {
        String trimmed = trimToNull(raw);
        if (trimmed == null) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing " + fieldName);
        try {
            return UUID.fromString(trimmed);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid " + fieldName + " UUID");
        }
    }
}
