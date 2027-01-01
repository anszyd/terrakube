package io.terrakube.api;

import io.restassured.response.Response;
import io.terrakube.api.repository.VcsRepository;
import io.terrakube.api.rs.ExecutionMode;
import io.terrakube.api.rs.Organization;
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
    @Autowired private VcsRepository vcsRepository;
    @Autowired private JdbcTemplate jdbcTemplate;

    private final List<UUID> wsIds = new ArrayList<>();
    private final List<UUID> vcsIds = new ArrayList<>();
    private Organization org;

    @AfterEach
    void cleanup() {
        wsIds.forEach(id -> jdbcTemplate.update("DELETE FROM workspace WHERE id = ?", id.toString()));
        vcsIds.forEach(vcsRepository::deleteById);
        if (org != null && org.getId() != null) {
            organizationRepository.deleteById(org.getId());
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

        Vcs used = createVcs("used-" + s);
        Vcs unused = createVcs("unused-" + s);
        for (int i = 0; i < 3; i++) {
            Workspace w = new Workspace();
            w.setName("ws-" + i + "-" + s);
            w.setSource("https://github.com/example/repo.git");
            w.setBranch("main");
            w.setTerraformVersion("1.9.0");
            w.setOrganization(org);
            w.setVcs(used);
            wsIds.add(workspaceRepository.saveAndFlush(w).getId());
        }

        String adminPat = generatePAT("TERRAKUBE_ADMIN");
        Response resp = given()
                .header("Authorization", "Bearer " + adminPat)
                .queryParam("filter[workspace]", "vcs.id==" + used.getId())
                .queryParam("page[size]", "1")
                .queryParam("page[totals]", "")
                .queryParam("fields[workspace]", "name")
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace");
        resp.then().statusCode(HttpStatus.OK.value());
        assertThat(resp.jsonPath().getList("data")).hasSize(1);
        assertThat(resp.jsonPath().getInt("meta.page.totalRecords")).isEqualTo(3);

        Response emptyResp = given()
                .header("Authorization", "Bearer " + adminPat)
                .queryParam("filter[workspace]", "vcs.id==" + unused.getId())
                .queryParam("page[size]", "1")
                .queryParam("page[totals]", "")
                .queryParam("fields[workspace]", "name")
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace");
        emptyResp.then().statusCode(HttpStatus.OK.value());
        assertThat(emptyResp.jsonPath().getList("data")).isEmpty();
        assertThat(emptyResp.jsonPath().getInt("meta.page.totalRecords")).isZero();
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
