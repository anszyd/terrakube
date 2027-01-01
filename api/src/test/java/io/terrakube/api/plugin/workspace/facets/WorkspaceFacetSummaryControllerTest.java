package io.terrakube.api.plugin.workspace.facets;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.Authentication;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class WorkspaceFacetSummaryControllerTest {

    @Test
    void forwardsFiltersAndSerializesFacetCounts() throws Exception {
        WorkspaceFacetSummaryService service = mock(WorkspaceFacetSummaryService.class);
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(new WorkspaceFacetSummaryController(service)).build();

        String orgId = UUID.randomUUID().toString();
        Authentication auth = mock(Authentication.class);
        WorkspaceFacetSummaryService.FacetQuery expectedQuery = new WorkspaceFacetSummaryService.FacetQuery(
                "__unassigned__", "api", "running", "COMPLIANT", true, "drifted", true, List.of("env=prod", "team"));
        WorkspaceFacetSummaryResponse payload = new WorkspaceFacetSummaryResponse(
                orgId,
                Map.of("All", 4L, "running", 2L, "waitingApproval", 1L, "drifted", 1L),
                Map.of("All", 4L, "COMPLIANT", 3L, "UNKNOWN", 1L),
                Map.of("All", 4L, "drifted", 1L, "clean", 3L));
        when(service.getFacetSummary(eq(orgId), eq(expectedQuery), eq(auth))).thenReturn(payload);

        mockMvc.perform(get("/workspaces/v1/organization/{orgId}/facets", orgId)
                        .param("projectId", "__unassigned__")
                        .param("search", "api")
                        .param("status", "running")
                        .param("policyStatus", "COMPLIANT")
                        .param("drift", "true")
                        .param("driftStatus", "drifted")
                        .param("pricedOnly", "true")
                        .param("tag", "env=prod", "team")
                        .principal(auth))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.organizationId").value(orgId))
                .andExpect(jsonPath("$.statusCounts.All").value(4))
                .andExpect(jsonPath("$.statusCounts.waitingApproval").value(1))
                .andExpect(jsonPath("$.policyCounts.COMPLIANT").value(3))
                .andExpect(jsonPath("$.driftCounts.drifted").value(1));

        verify(service).getFacetSummary(orgId, expectedQuery, auth);
    }
}
