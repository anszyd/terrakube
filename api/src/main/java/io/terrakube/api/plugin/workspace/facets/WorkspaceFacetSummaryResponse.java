package io.terrakube.api.plugin.workspace.facets;

import java.util.Map;

public record WorkspaceFacetSummaryResponse(
        String organizationId,
        Map<String, Long> statusCounts,
        Map<String, Long> policyCounts,
        Map<String, Long> driftCounts) {
}
