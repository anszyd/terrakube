package io.terrakube.api;

import io.restassured.response.Response;
import io.terrakube.api.rs.ExecutionMode;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.vcs.Vcs;
import io.terrakube.api.rs.vcs.VcsStatus;
import io.terrakube.api.rs.vcs.VcsType;
import io.terrakube.api.rs.workspace.Workspace;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;

class WorkspaceVcsIndexTests extends ServerApplicationTests {

    @Autowired private DataSource dataSource;
    @Autowired private JdbcTemplate jdbcTemplate;

    private final List<UUID> wsIds = new ArrayList<>();
    private final List<UUID> vcsIds = new ArrayList<>();
    private final List<UUID> teamIds = new ArrayList<>();
    private Organization org;

    @AfterEach
    void cleanup() {
        wsIds.forEach(id -> jdbcTemplate.update("DELETE FROM workspace WHERE id = ?", id.toString()));
        wsIds.clear();
        vcsIds.forEach(vcsRepository::deleteById);
        vcsIds.clear();
        teamIds.forEach(teamRepository::deleteById);
        teamIds.clear();
        if (org != null && org.getId() != null) {
            organizationRepository.deleteById(org.getId());
            org = null;
        }
    }

    @Test
    void indexExistsOnWorkspaceVcsIdAndDeleted() throws Exception {
        List<String> columns = new ArrayList<>();
        try (Connection conn = dataSource.getConnection()) {
            DatabaseMetaData meta = conn.getMetaData();
            try (ResultSet rs = meta.getIndexInfo(null, null, "WORKSPACE", false, false)) {
                while (rs.next()) {
                    if ("idx_workspace_vcs_id".equalsIgnoreCase(rs.getString("INDEX_NAME"))) {
                        columns.add(rs.getString("COLUMN_NAME").toLowerCase(Locale.ROOT));
                    }
                }
            }
            if (columns.isEmpty()) {
                try (ResultSet rs = meta.getIndexInfo(null, null, "workspace", false, false)) {
                    while (rs.next()) {
                        if ("idx_workspace_vcs_id".equalsIgnoreCase(rs.getString("INDEX_NAME"))) {
                            columns.add(rs.getString("COLUMN_NAME").toLowerCase(Locale.ROOT));
                        }
                    }
                }
            }
        }
        assertThat(columns).containsExactly("vcs_id", "deleted");
    }

    @Test
    void countsWorkspacesByVcsWithPageSizeOneAndTotals() {
        String s = UUID.randomUUID().toString().substring(0, 8);
        org = new Organization();
        org.setName("vcs-idx-org-" + s);
        org.setExecutionMode(ExecutionMode.remote);
        org = organizationRepository.saveAndFlush(org);

        String orgTeamName = "VCS_ORG_ADMIN_" + s;
        createOrgTeam(orgTeamName);

        Vcs used = createVcs("used-" + s);
        Vcs unused = createVcs("unused-" + s);
        for (int i = 0; i < 3; i++) {
            createWorkspace("ws-" + i + "-" + s, used, false);
        }
        // Soft-deleted workspace referencing the same VCS must be excluded from totalRecords.
        createWorkspace("ws-deleted-" + s, used, true);

        // Verify both superuser and non-superuser org team (evaluated via WorkspaceReadFilter).
        assertVcsWorkspaceCount(generatePAT("TERRAKUBE_ADMIN"), used, 3, 1);
        assertVcsWorkspaceCount(generatePAT("TERRAKUBE_ADMIN"), unused, 0, 0);

        String teamPat = generatePAT(orgTeamName);
        assertVcsWorkspaceCount(teamPat, used, 3, 1);
        assertVcsWorkspaceCount(teamPat, unused, 0, 0);
    }

    private void assertVcsWorkspaceCount(String pat, Vcs vcs, int expectedTotal, int expectedPageSize) {
        Response resp = given()
                .header("Authorization", "Bearer " + pat)
                .queryParam("filter[workspace]", "vcs.id==\"" + vcs.getId() + "\"")
                .queryParam("page[size]", "1")
                .queryParam("page[totals]", "")
                .queryParam("fields[workspace]", "name")
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace");
        resp.then().statusCode(HttpStatus.OK.value());
        assertThat(resp.jsonPath().getList("data")).hasSize(expectedPageSize);
        assertThat(resp.jsonPath().getInt("meta.page.totalRecords")).isEqualTo(expectedTotal);
    }

    private void createOrgTeam(String name) {
        Team team = new Team();
        team.setOrganization(org);
        team.setName(name);
        team.setRole("admin");
        team.setManageState(true);
        team.setManageCollection(true);
        team.setManageJob(true);
        team.setManageWorkspace(true);
        team.setManageModule(true);
        team.setManageProvider(true);
        team.setManageVcs(true);
        team.setManageTemplate(true);
        team.setManagePolicies(true);
        team.setPlanJob(true);
        team.setApproveJob(true);
        team.setDestroyJob(true);
        teamIds.add(teamRepository.saveAndFlush(team).getId());
    }

    private void createWorkspace(String name, Vcs vcs, boolean deleted) {
        Workspace w = new Workspace();
        w.setName(name);
        w.setSource("https://github.com/example/repo.git");
        w.setBranch("main");
        w.setTerraformVersion("1.9.0");
        w.setOrganization(org);
        w.setVcs(vcs);
        w.setDeleted(deleted);
        wsIds.add(workspaceRepository.saveAndFlush(w).getId());
    }

    private Vcs createVcs(String name) {
        Vcs vcs = new Vcs();
        vcs.setName(name);
        vcs.setDescription("test");
        vcs.setVcsType(VcsType.GITHUB);
        vcs.setStatus(VcsStatus.COMPLETED);
        vcs.setOrganization(org);
        vcs = vcsRepository.saveAndFlush(vcs);
        vcsIds.add(vcs.getId());
        return vcs;
    }
}
