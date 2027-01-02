package io.terrakube.api.plugin.cost;

import io.terrakube.api.plugin.workspace.WorkspaceRollupAccessService;
import io.terrakube.api.plugin.workspace.WorkspaceRollupAccessService.AccessScope;
import io.terrakube.api.plugin.workspace.WorkspaceRollupAccessService.ResolvedRollupTarget;
import io.terrakube.api.repository.WorkspaceRepository;
import io.terrakube.api.rs.project.Project;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigDecimal;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class WorkspaceCostRollupService {

    private static final String UNASSIGNED_KEY = "__unassigned__";
    private static final String UNASSIGNED_NAME = "Unassigned";
    private static final String OTHER_KEY = "__other__";
    private static final String OTHER_NAME = "Other";

    private final WorkspaceRepository workspaceRepository;
    private final WorkspaceRollupAccessService rollupAccessService;

    @Transactional(readOnly = true)
    public WorkspaceCostRollupResponse getCostSummary(
            String organizationIdRaw,
            String projectIdRaw,
            Authentication authentication) {
        ResolvedRollupTarget target = rollupAccessService.resolve(
                organizationIdRaw, projectIdRaw, authentication, "organization cost summary");
        AccessScope scope = target.scope();
        UUID organizationId = scope.organizationId();
        UUID projectId = target.projectId();
        boolean unassignedOnly = target.unassignedOnly();
        Project project = target.project();

        List<WorkspaceRepository.WorkspaceCostAggregate> rows = loadAggregates(
                organizationId, projectId, unassignedOnly,
                scope.superUser(), scope.groups(), scope.hasOrgTeam(), scope.canManageAllWorkspacesInOrg());

        long totalVisibleWorkspaces = rows.stream().mapToLong(WorkspaceRepository.WorkspaceCostAggregate::getTotalCount).sum();
        if (project != null && !scope.superUser() && !scope.canManageAllWorkspacesInOrg() && totalVisibleWorkspaces == 0) {
            if (!rollupAccessService.hasDirectProjectAccess(project, scope)) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Project not found");
            }
        }

        boolean canSeeAllProjects = scope.superUser() || scope.canManageAllWorkspacesInOrg();
        Set<UUID> visibleProjectIds = canSeeAllProjects
                ? Set.of()
                : safeVisibleProjectIds(organizationId, scope.groups());

        String responseProjectId = unassignedOnly
                ? UNASSIGNED_KEY
                : (projectId != null ? projectId.toString() : null);

        return aggregate(organizationId, responseProjectId, rows, canSeeAllProjects, visibleProjectIds);
    }

    private Set<UUID> safeVisibleProjectIds(UUID organizationId, Set<String> groups) {
        if (groups.isEmpty()) {
            return Set.of();
        }
        Set<UUID> ids = workspaceRepository.findAccessibleProjectIds(organizationId, groups);
        return ids != null ? ids : Set.of();
    }

    private List<WorkspaceRepository.WorkspaceCostAggregate> loadAggregates(
            UUID organizationId,
            UUID projectId,
            boolean unassignedOnly,
            boolean superUser,
            Set<String> groups,
            boolean hasOrgTeam,
            boolean canManageAllWorkspacesInOrg) {
        if (unassignedOnly) {
            return superUser
                    ? workspaceRepository.aggregateUnassignedCostsForSuperUser(organizationId)
                    : workspaceRepository.aggregateUnassignedCostsForGroups(organizationId, groups, hasOrgTeam);
        }
        if (superUser) {
            return projectId != null
                    ? workspaceRepository.aggregateProjectCostsForSuperUser(organizationId, projectId)
                    : workspaceRepository.aggregateOrganizationCostsForSuperUser(organizationId);
        }
        return projectId != null
                ? workspaceRepository.aggregateProjectCostsForGroups(
                        organizationId, projectId, groups, hasOrgTeam, canManageAllWorkspacesInOrg)
                : workspaceRepository.aggregateOrganizationCostsForGroups(
                        organizationId, groups, hasOrgTeam, canManageAllWorkspacesInOrg);
    }

    private static WorkspaceCostRollupResponse aggregate(
            UUID organizationId,
            String responseProjectId,
            List<WorkspaceRepository.WorkspaceCostAggregate> rows,
            boolean canSeeAllProjects,
            Set<UUID> visibleProjectIds) {
        Map<String, CurrencyAccumulator> orgByCurrency = new HashMap<>();
        Map<String, ProjectAccumulator> byProject = new HashMap<>();
        int totalWorkspaces = 0;
        int pricedWorkspaces = 0;

        for (WorkspaceRepository.WorkspaceCostAggregate row : rows) {
            int rowTotal = Math.toIntExact(row.getTotalCount());
            int rowPriced = Math.toIntExact(row.getPricedCount());
            totalWorkspaces += rowTotal;
            if (rowPriced <= 0) {
                continue;
            }

            pricedWorkspaces += rowPriced;
            BigDecimal rowCost = row.getTotalCost() != null ? row.getTotalCost() : BigDecimal.ZERO;
            String currency = InfracostContextExtractor.sanitizeCurrency(row.getCostCurrency());
            orgByCurrency.computeIfAbsent(currency, k -> new CurrencyAccumulator()).add(rowCost, rowPriced);

            UUID rowProjId = row.getProjectId();
            final String projKey;
            final String outProjectId;
            final String projName;
            if (rowProjId == null) {
                projKey = UNASSIGNED_KEY;
                outProjectId = null;
                projName = UNASSIGNED_NAME;
            } else if (!canSeeAllProjects && !visibleProjectIds.contains(rowProjId)) {
                projKey = OTHER_KEY;
                outProjectId = null;
                projName = OTHER_NAME;
            } else {
                projKey = rowProjId.toString();
                outProjectId = rowProjId.toString();
                projName = row.getProjectName() != null && !row.getProjectName().isBlank()
                        ? row.getProjectName()
                        : UNASSIGNED_NAME;
            }
            ProjectAccumulator projAcc = byProject.computeIfAbsent(
                    projKey,
                    k -> new ProjectAccumulator(outProjectId, projName));
            projAcc.add(currency, rowCost, rowPriced);
        }

        List<WorkspaceCostRollupResponse.CurrencyTotal> currencyTotals = toSortedCurrencyTotals(orgByCurrency);
        List<WorkspaceCostRollupResponse.ProjectTotal> projectTotals = byProject.values().stream()
                .map(ProjectAccumulator::toRecord)
                .sorted(Comparator
                        .comparingInt(WorkspaceCostRollupResponse.ProjectTotal::pricedCount).reversed()
                        .thenComparing(WorkspaceCostRollupResponse.ProjectTotal::projectName, String.CASE_INSENSITIVE_ORDER))
                .toList();

        return new WorkspaceCostRollupResponse(
                organizationId.toString(),
                responseProjectId,
                totalWorkspaces,
                pricedWorkspaces,
                true,
                currencyTotals,
                projectTotals
        );
    }

    private static List<WorkspaceCostRollupResponse.CurrencyTotal> toSortedCurrencyTotals(
            Map<String, CurrencyAccumulator> map) {
        return map.entrySet().stream()
                .map(e -> new WorkspaceCostRollupResponse.CurrencyTotal(
                        e.getKey(),
                        e.getValue().total,
                        e.getValue().count))
                .sorted(Comparator
                        .comparingInt(WorkspaceCostRollupResponse.CurrencyTotal::pricedCount).reversed()
                        .thenComparing(WorkspaceCostRollupResponse.CurrencyTotal::currency))
                .toList();
    }

    private static final class CurrencyAccumulator {
        private BigDecimal total = BigDecimal.ZERO;
        private int count = 0;

        void add(BigDecimal amount, int pricedCount) {
            total = total.add(amount);
            count += pricedCount;
        }
    }

    private static final class ProjectAccumulator {
        private final String projectId;
        private final String projectName;
        private int pricedCount = 0;
        private final Map<String, CurrencyAccumulator> byCurrency = new HashMap<>();

        ProjectAccumulator(String projectId, String projectName) {
            this.projectId = projectId;
            this.projectName = projectName;
        }

        void add(String currency, BigDecimal cost, int count) {
            pricedCount += count;
            byCurrency.computeIfAbsent(currency, k -> new CurrencyAccumulator()).add(cost, count);
        }

        WorkspaceCostRollupResponse.ProjectTotal toRecord() {
            return new WorkspaceCostRollupResponse.ProjectTotal(
                    projectId,
                    projectName,
                    pricedCount,
                    toSortedCurrencyTotals(byCurrency)
            );
        }
    }
}
