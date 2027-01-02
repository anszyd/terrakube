package io.terrakube.api.plugin.workspace.facets;

import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequiredArgsConstructor
@RequestMapping("/workspaces/v1/organization/{organizationId}/facets")
public class WorkspaceFacetSummaryController {

    private final WorkspaceFacetSummaryService facetSummaryService;

    @GetMapping(produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<WorkspaceFacetSummaryResponse> getFacets(
            @PathVariable("organizationId") String organizationId,
            @RequestParam(name = "projectId", required = false) String projectId,
            @RequestParam(name = "search", required = false) String search,
            @RequestParam(name = "status", required = false) String status,
            @RequestParam(name = "policyStatus", required = false) String policyStatus,
            @RequestParam(name = "drift", required = false) Boolean drift,
            @RequestParam(name = "driftStatus", required = false) String driftStatus,
            @RequestParam(name = "pricedOnly", required = false) Boolean pricedOnly,
            @RequestParam(name = "tag", required = false) List<String> tagFilters,
            Authentication authentication) {
        WorkspaceFacetSummaryService.FacetQuery query = new WorkspaceFacetSummaryService.FacetQuery(
                projectId,
                search,
                status,
                policyStatus,
                Boolean.TRUE.equals(drift),
                driftStatus,
                Boolean.TRUE.equals(pricedOnly),
                tagFilters == null ? List.of() : tagFilters
        );
        return ResponseEntity.ok(facetSummaryService.getFacetSummary(organizationId, query, authentication));
    }
}
