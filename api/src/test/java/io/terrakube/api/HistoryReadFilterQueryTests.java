package io.terrakube.api;

import io.terrakube.api.repository.AccessRepository;
import io.terrakube.api.repository.HistoryRepository;
import io.terrakube.api.repository.ProjectAccessRepository;
import io.terrakube.api.rs.ExecutionMode;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.project.Project;
import io.terrakube.api.rs.project.access.ProjectAccess;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.workspace.Workspace;
import io.terrakube.api.rs.workspace.access.Access;
import io.terrakube.api.rs.workspace.history.History;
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
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.mockito.Mockito.when;

/**
 * Verifies {@code HistoryReadFilter} unlocks server-side pagination/sorting on {@link History}
 * without RBAC joins while preserving exact {@code canManageState} semantics across roles.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "spring.quartz.auto-startup=false")
@Import(HistoryReadFilterQueryTests.InspectorConfig.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class HistoryReadFilterQueryTests extends ServerApplicationTests {

    @Autowired
    private SqlRecorder sqlRecorder;
    @Autowired
    private HistoryRepository historyRepository;
    @Autowired
    private ProjectAccessRepository projectAccessRepository;
    @Autowired
    private AccessRepository accessRepository;

    private Organization org;
    private Project alpha;
    private Workspace wsAlpha;
    private Workspace wsOther;
    private final List<UUID> createdHistoryIds = new ArrayList<>();
    private final List<UUID> createdAccessIds = new ArrayList<>();
    private final List<UUID> createdProjectAccessIds = new ArrayList<>();
    private final List<UUID> createdWorkspaceIds = new ArrayList<>();
    private final List<UUID> createdProjectIds = new ArrayList<>();
    private final List<UUID> createdTeamIds = new ArrayList<>();

    private String writerGroup;
    private String readerGroup;
    private String projStateGroup;
    private String wsStateGroup;

    @BeforeEach
    void seed() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        writerGroup = "HRF_WRITE_" + suffix;
        readerGroup = "HRF_READ_" + suffix;
        projStateGroup = "HRF_PSTATE_" + suffix;
        wsStateGroup = "HRF_WSTATE_" + suffix;

        org = new Organization();
        org.setName("hrf-org-" + suffix);
        org.setExecutionMode(ExecutionMode.remote);
        org = organizationRepository.saveAndFlush(org);

        createdTeamIds.add(teamRepository.saveAndFlush(buildTeam(writerGroup, "write", false)).getId());
        createdTeamIds.add(teamRepository.saveAndFlush(buildTeam(readerGroup, "read", true)).getId()); // role supersedes flag

        alpha = new Project();
        alpha.setName("alpha-" + suffix);
        alpha.setOrganization(org);
        alpha = projectRepository.saveAndFlush(alpha);
        createdProjectIds.add(alpha.getId());

        ProjectAccess pa = new ProjectAccess();
        pa.setProject(alpha);
        pa.setName(projStateGroup);
        pa.setRole("custom");
        pa.setManageState(true);
        createdProjectAccessIds.add(projectAccessRepository.saveAndFlush(pa).getId());

        wsAlpha = createWorkspace("ws-alpha-" + suffix, alpha);
        wsOther = createWorkspace("ws-other-" + suffix, null);

        Access wsAccess = new Access();
        wsAccess.setWorkspace(wsOther);
        wsAccess.setName(wsStateGroup);
        wsAccess.setRole("write");
        createdAccessIds.add(accessRepository.saveAndFlush(wsAccess).getId());

        long base = System.currentTimeMillis() - 60_000L;
        for (int i = 1; i <= 5; i++) {
            createHistory(wsAlpha, "job-" + i, i, new Date(base + i * 1000L));
        }
        createHistory(wsOther, "other-1", 1, new Date(base + 10_000L));
    }

    @AfterEach
    void cleanup() {
        createdHistoryIds.forEach(id -> historyRepository.findById(id).ifPresent(historyRepository::delete));
        createdAccessIds.forEach(id -> accessRepository.findById(id).ifPresent(accessRepository::delete));
        createdProjectAccessIds.forEach(id -> projectAccessRepository.findById(id).ifPresent(projectAccessRepository::delete));
        createdWorkspaceIds.forEach(id -> workspaceRepository.findById(id).ifPresent(workspaceRepository::delete));
        createdProjectIds.forEach(id -> projectRepository.findById(id).ifPresent(projectRepository::delete));
        createdTeamIds.forEach(id -> teamRepository.findById(id).ifPresent(teamRepository::delete));
        if (org != null && org.getId() != null) {
            organizationRepository.findById(org.getId()).ifPresent(organizationRepository::delete);
        }
        createdHistoryIds.clear();
        createdAccessIds.clear();
        createdProjectAccessIds.clear();
        createdWorkspaceIds.clear();
        createdProjectIds.clear();
        createdTeamIds.clear();
    }

    @Test
    void paginatesLatestHistoryServerSideWithoutRbacJoins() {
        sqlRecorder.clear();
        given()
                .headers("Authorization", "Bearer " + generatePAT(writerGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + wsAlpha.getId()
                        + "/history?page[number]=1&page[size]=1&page[totals]&sort=-createdDate"
                        + "&fields[history]=jobReference,createdDate")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(1))
                .body("data[0].attributes.jobReference", equalTo("job-5"))
                .body("meta.page.totalRecords", equalTo(5));

        List<String> historySelects = sqlRecorder.snapshotLower().stream()
                .filter(s -> s.startsWith("select ") && (s.contains(" from history ") || s.contains(" left join history ")))
                .toList();
        assertThat(historySelects).isNotEmpty();
        for (String sql : historySelects) {
            assertThat(sql).doesNotContain("join team ");
            assertThat(sql).doesNotContain("join project_access ");
            assertThat(sql).doesNotContain("join access ");
        }

        // GraphQL history pagination returns exact totalRecords and newest entry.
        String gql = "{ organization(ids: [\"" + org.getId() + "\"]) { edges { node { "
                + "workspace(ids: [\"" + wsAlpha.getId() + "\"]) { edges { node { "
                + "history(first: 2, sort: \"-createdDate\") { edges { node { id jobReference } } pageInfo { totalRecords } } "
                + "} } } } } } }";
        given()
                .headers("Authorization", "Bearer " + generatePAT(writerGroup))
                .contentType("application/json")
                .body(Map.of("query", gql))
                .when()
                .post("/graphql/api/v1")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.organization.edges[0].node.workspace.edges[0].node.history.edges[0].node.jobReference", equalTo("job-5"))
                .body("data.organization.edges[0].node.workspace.edges[0].node.history.pageInfo.totalRecords", equalTo(5));
    }

    @Test
    void enforcesCanManageStateParityAndImmediateRevocation() {
        // Role "read" with manageState=true still sees 0 history rows.
        given()
                .headers("Authorization", "Bearer " + generatePAT(readerGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + wsOther.getId() + "/history?page[size]=10")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(0));

        // Project custom manageState=true sees alpha's 5 entries.
        given()
                .headers("Authorization", "Bearer " + generatePAT(projStateGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + wsAlpha.getId() + "/history?page[size]=10")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(5));

        // Workspace write access sees wsOther's 1 entry.
        given()
                .headers("Authorization", "Bearer " + generatePAT(wsStateGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + wsOther.getId() + "/history?page[size]=10")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(1));

        // Deleting grant revokes immediately on next request.
        UUID accessId = createdAccessIds.remove(0);
        accessRepository.deleteById(accessId);
        accessRepository.flush();
        given()
                .headers("Authorization", "Bearer " + generatePAT(wsStateGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + wsOther.getId() + "/history?page[size]=10")
                .then()
                .statusCode(HttpStatus.FORBIDDEN.value());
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

    private History createHistory(Workspace ws, String jobRef, int serial, Date createdDate) {
        History h = new History();
        h.setWorkspace(ws);
        h.setJobReference(jobRef);
        h.setSerial(serial);
        h.setOutput("http://example.test/state/" + jobRef + ".json");
        h.setCreatedDate(createdDate);
        h = historyRepository.saveAndFlush(h);
        createdHistoryIds.add(h.getId());
        return h;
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
    static class InspectorConfig {
        @Bean
        SqlRecorder sqlRecorder() {
            return new SqlRecorder();
        }

        @Bean
        HibernatePropertiesCustomizer inspectorCustomizer(SqlRecorder recorder) {
            return props -> props.put("hibernate.session_factory.statement_inspector", recorder);
        }
    }
}
