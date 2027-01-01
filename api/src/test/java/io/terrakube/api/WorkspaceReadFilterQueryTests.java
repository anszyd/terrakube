package io.terrakube.api;

import io.terrakube.api.repository.AccessRepository;
import io.terrakube.api.repository.ProjectAccessRepository;
import io.terrakube.api.rs.ExecutionMode;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.project.Project;
import io.terrakube.api.rs.project.access.ProjectAccess;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.workspace.Workspace;
import io.terrakube.api.rs.workspace.access.Access;
import org.hibernate.resource.jdbc.spi.StatementInspector;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.hibernate.autoconfigure.HibernatePropertiesCustomizer;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.test.annotation.DirtiesContext;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.mockito.Mockito.when;

/**
 * Verifies that {@code WorkspaceReadFilter} pre-resolves grants once per request so Elide
 * filters {@code workspace} directly on indexed columns without {@code LEFT JOIN team/project_access/access},
 * {@code SELECT DISTINCT}, or per-workspace {@code FROM access} follow-up lookups, while preserving
 * full RBAC parity and immediate revocation on the next request.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "spring.quartz.auto-startup=false")
@Import(WorkspaceReadFilterQueryTests.InspectorConfiguration.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class WorkspaceReadFilterQueryTests extends ServerApplicationTests {

    @Autowired
    private SqlRecorder sqlRecorder;

    @Autowired
    private ProjectAccessRepository projectAccessRepository;

    @Autowired
    private AccessRepository accessRepository;

    private Organization org;
    private Project alpha;
    private Project beta;
    private Workspace unassignedWs;
    private Workspace alphaWs;
    private Workspace betaWs;

    private String adminGroup;
    private String readerGroup;
    private String projectGroup;
    private String workspaceGroup;
    private String outsiderGroup;

    private final List<UUID> createdAccessIds = new ArrayList<>();
    private final List<UUID> createdProjectAccessIds = new ArrayList<>();
    private final List<UUID> createdWorkspaceIds = new ArrayList<>();
    private final List<UUID> createdProjectIds = new ArrayList<>();
    private final List<UUID> createdTeamIds = new ArrayList<>();

    @BeforeEach
    void seed() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        adminGroup = "WRF_ADMIN_" + suffix;
        readerGroup = "WRF_READER_" + suffix;
        projectGroup = "WRF_PROJ_" + suffix;
        workspaceGroup = "WRF_WS_" + suffix;
        outsiderGroup = "WRF_OUT_" + suffix;

        org = new Organization();
        org.setName("wrf-org-" + suffix);
        org.setExecutionMode(ExecutionMode.remote);
        org = organizationRepository.saveAndFlush(org);

        createdTeamIds.add(teamRepository.saveAndFlush(buildTeam(adminGroup, "admin", true)).getId());
        createdTeamIds.add(teamRepository.saveAndFlush(buildTeam(readerGroup, "read", false)).getId());

        alpha = createProject("alpha-" + suffix);
        beta = createProject("beta-" + suffix);

        ProjectAccess pa = new ProjectAccess();
        pa.setProject(alpha);
        pa.setName(projectGroup);
        pa.setRole("read");
        createdProjectAccessIds.add(projectAccessRepository.saveAndFlush(pa).getId());

        unassignedWs = createWorkspace("ws-unassigned-" + suffix, null);
        alphaWs = createWorkspace("ws-alpha-" + suffix, alpha);
        betaWs = createWorkspace("ws-beta-" + suffix, beta);

        Access wsAccess = new Access();
        wsAccess.setWorkspace(unassignedWs);
        wsAccess.setName(workspaceGroup);
        wsAccess.setRole("read");
        createdAccessIds.add(accessRepository.saveAndFlush(wsAccess).getId());
    }

    @AfterEach
    void cleanup() {
        createdAccessIds.forEach(id -> accessRepository.findById(id).ifPresent(accessRepository::delete));
        createdProjectAccessIds.forEach(id -> projectAccessRepository.findById(id).ifPresent(projectAccessRepository::delete));
        createdWorkspaceIds.forEach(id -> workspaceRepository.findById(id).ifPresent(workspaceRepository::delete));
        createdProjectIds.forEach(id -> projectRepository.findById(id).ifPresent(projectRepository::delete));
        createdTeamIds.forEach(id -> teamRepository.findById(id).ifPresent(teamRepository::delete));
        if (org != null && org.getId() != null) {
            organizationRepository.findById(org.getId()).ifPresent(organizationRepository::delete);
        }
        createdAccessIds.clear();
        createdProjectAccessIds.clear();
        createdWorkspaceIds.clear();
        createdProjectIds.clear();
        createdTeamIds.clear();
    }

    @Test
    void orgAdminGraphQlAndJsonApiAvoidRbacJoinsAndAccessLookups() {
        String gql = "{ organization(ids: [\"" + org.getId() + "\"]) { edges { node { id "
                + "workspace(first: 20, sort: \"-lastJobDate\") { edges { node { id name } } "
                + "pageInfo { totalRecords hasNextPage } } } } } }";

        sqlRecorder.clear();
        given()
                .headers("Authorization", "Bearer " + generatePAT(adminGroup))
                .contentType("application/json")
                .body(Map.of("query", gql))
                .when()
                .post("/graphql/api/v1")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.organization.edges[0].node.workspace.edges.size()", equalTo(3))
                .body("data.organization.edges[0].node.workspace.pageInfo.totalRecords", equalTo(3));

        List<String> gqlSql = sqlRecorder.snapshotLower();
        assertNoWorkspaceRbacJoinsOrDistinct(gqlSql);

        sqlRecorder.clear();
        given()
                .headers("Authorization", "Bearer " + generatePAT(adminGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace?page[size]=20&sort=-lastJobDate")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(3));

        List<String> listSql = sqlRecorder.snapshotLower();
        assertNoWorkspaceRbacJoinsOrDistinct(listSql);

        sqlRecorder.clear();
        given()
                .headers("Authorization", "Bearer " + generatePAT(adminGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + alphaWs.getId() + "?fields[workspace]=name")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.id", equalTo(alphaWs.getId().toString()));

        List<String> singleSql = sqlRecorder.snapshotLower();
        assertThat(singleSql.stream()
                .filter(s -> s.contains("from access ") || s.contains("from access a"))
                .filter(s -> s.contains("where a1_0.workspace_id"))
                .toList())
                .as("Org admin single-workspace GET must not hydrate workspace.access collections")
                .isEmpty();
    }

    @Test
    void rbacParityAcrossPersonasAndImmediateRevocation() {
        assertVisibleIds(adminGroup, List.of(unassignedWs.getId(), alphaWs.getId(), betaWs.getId()));
        assertVisibleIds(readerGroup, List.of(unassignedWs.getId()));
        assertVisibleIds(projectGroup, List.of(alphaWs.getId()));
        assertVisibleIds(workspaceGroup, List.of(unassignedWs.getId()));
        // Outsider has no org, project, or workspace grant -> 403 at Organization read check.
        given()
                .headers("Authorization", "Bearer " + generatePAT(outsiderGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace")
                .then()
                .statusCode(HttpStatus.FORBIDDEN.value());

        // Deleting a grant must take effect immediately on the next HTTP request (no cross-request cache).
        // With readerGroup, HTTP stays 200 and alphaWs disappears immediately from WorkspaceReadFilter results.
        UUID projectAccessId = createdProjectAccessIds.remove(0);
        projectAccessRepository.deleteById(projectAccessId);
        projectAccessRepository.flush();
        assertVisibleIds(List.of(readerGroup, projectGroup), List.of(unassignedWs.getId()));
        given()
                .headers("Authorization", "Bearer " + generatePAT(projectGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace")
                .then()
                .statusCode(HttpStatus.FORBIDDEN.value());

        UUID accessId = createdAccessIds.remove(0);
        accessRepository.deleteById(accessId);
        accessRepository.flush();
        given()
                .headers("Authorization", "Bearer " + generatePAT(workspaceGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace")
                .then()
                .statusCode(HttpStatus.FORBIDDEN.value());
        assertVisibleIds(readerGroup, List.of(unassignedWs.getId()));
    }

    private void assertVisibleIds(String group, List<UUID> expectedIds) {
        assertVisibleIds(List.of(group), expectedIds);
    }

    private void assertVisibleIds(List<String> groups, List<UUID> expectedIds) {
        List<String> actual = given()
                .headers("Authorization", "Bearer " + generatePAT(groups.toArray(String[]::new)))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace")
                .then()
                .statusCode(HttpStatus.OK.value())
                .extract()
                .jsonPath()
                .getList("data.id", String.class);

        List<String> expected = expectedIds.stream().map(UUID::toString).toList();
        assertThat(actual).as("Visible workspaces for groups %s", groups).containsExactlyInAnyOrderElementsOf(expected);
    }

    private void assertNoWorkspaceRbacJoinsOrDistinct(List<String> queries) {
        List<String> workspaceSelects = queries.stream()
                .filter(s -> s.startsWith("select "))
                .filter(s -> s.contains(" from workspace ") || s.contains(" left join workspace "))
                .toList();
        assertThat(workspaceSelects).isNotEmpty();
        for (String sql : workspaceSelects) {
            assertThat(sql).as("No team join in workspace query: %s", sql).doesNotContain("join team ");
            assertThat(sql).as("No project_access join in workspace query: %s", sql).doesNotContain("join project_access ");
            assertThat(sql).as("No access join in workspace query: %s", sql).doesNotContain("join access ");
        }
    }

    private Project createProject(String name) {
        Project project = new Project();
        project.setName(name);
        project.setOrganization(org);
        project = projectRepository.saveAndFlush(project);
        createdProjectIds.add(project.getId());
        return project;
    }

    private Workspace createWorkspace(String name, Project project) {
        Workspace ws = new Workspace();
        ws.setName(name);
        ws.setSource("empty");
        ws.setBranch("main");
        ws.setTerraformVersion("1.14.0");
        ws.setOrganization(org);
        ws.setProject(project);
        ws = workspaceRepository.saveAndFlush(ws);
        createdWorkspaceIds.add(ws.getId());
        return ws;
    }

    private Team buildTeam(String name, String role, boolean allFlags) {
        Team team = new Team();
        team.setOrganization(org);
        team.setName(name);
        team.setRole(role);
        team.setManageState(allFlags);
        team.setManageCollection(allFlags);
        team.setManageJob(allFlags);
        team.setManageWorkspace(allFlags);
        team.setManageModule(allFlags);
        team.setManageProvider(allFlags);
        team.setManageVcs(allFlags);
        team.setManageTemplate(allFlags);
        team.setManagePolicies(allFlags);
        team.setPlanJob(allFlags);
        team.setApproveJob(allFlags);
        team.setDestroyJob(allFlags);
        return team;
    }

    static class SqlRecorder implements StatementInspector {
        private final List<String> statements = new CopyOnWriteArrayList<>();

        void clear() {
            statements.clear();
        }

        List<String> snapshotLower() {
            return statements.stream().map(String::toLowerCase).toList();
        }

        @Override
        public String inspect(String sql) {
            if (sql != null) {
                statements.add(sql);
            }
            return sql;
        }
    }

    @TestConfiguration
    static class InspectorConfiguration {
        @Bean
        SqlRecorder sqlRecorder() {
            return new SqlRecorder();
        }

        @Bean
        HibernatePropertiesCustomizer statementInspectorCustomizer(SqlRecorder recorder) {
            return props -> props.put("hibernate.session_factory.statement_inspector", recorder);
        }
    }
}
