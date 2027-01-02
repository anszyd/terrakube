package io.terrakube.api;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import io.terrakube.api.repository.AccessRepository;
import io.terrakube.api.repository.HistoryRepository;
import io.terrakube.api.repository.ProjectAccessRepository;
import io.terrakube.api.repository.StepRepository;
import io.terrakube.api.rs.ExecutionMode;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.job.JobStatus;
import io.terrakube.api.rs.job.step.Step;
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
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.hibernate.autoconfigure.HibernatePropertiesCustomizer;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;

import javax.crypto.SecretKey;
import javax.sql.DataSource;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.Mockito.when;

/**
 * Consolidated integration verification for {@code WorkspaceReadFilter}, {@code JobReadFilter},
 * {@code HistoryReadFilter}, single-request RBAC memoization + mutation invalidation, internal
 * token isolation, and supporting database indexes.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "spring.quartz.auto-startup=false")
@Import(RbacReadFilterPaginationTests.InspectorConfiguration.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class RbacReadFilterPaginationTests extends ServerApplicationTests {

    @Autowired
    private SqlRecorder sqlRecorder;

    @Autowired
    private ProjectAccessRepository projectAccessRepository;

    @Autowired
    private AccessRepository accessRepository;

    @Autowired
    private HistoryRepository historyRepository;

    @Autowired
    private StepRepository stepRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private DataSource dataSource;

    @Value("${io.terrakube.token.internal}")
    private String internalSecret;

    private Organization org;
    private Project alpha;
    private Workspace unassignedWs;
    private Workspace alphaWs;
    private Workspace deletedWs;
    private Job alphaJob;
    private Job deletedWsJob;
    private Step runningStep;
    private History alphaHistory;

    private String adminGroup;
    private String readerGroup;
    private String projectGroup;
    private String workspaceGroup;
    private String outsiderGroup;

    private final List<UUID> createdAccessIds = new ArrayList<>();
    private final List<UUID> createdProjectAccessIds = new ArrayList<>();
    private final List<UUID> createdHistoryIds = new ArrayList<>();
    private final List<Integer> createdJobIds = new ArrayList<>();
    private final List<UUID> createdWorkspaceIds = new ArrayList<>();
    private final List<UUID> createdProjectIds = new ArrayList<>();
    private final List<UUID> createdTeamIds = new ArrayList<>();

    @BeforeEach
    void seed() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        adminGroup = "RFP_ADMIN_" + suffix;
        readerGroup = "RFP_READER_" + suffix;
        projectGroup = "RFP_PROJ_" + suffix;
        workspaceGroup = "RFP_WS_" + suffix;
        outsiderGroup = "RFP_OUT_" + suffix;

        org = new Organization();
        org.setName("rfp-org-" + suffix);
        org.setExecutionMode(ExecutionMode.remote);
        org = organizationRepository.saveAndFlush(org);

        createdTeamIds.add(teamRepository.saveAndFlush(buildTeam(adminGroup, "admin", true)).getId());
        createdTeamIds.add(teamRepository.saveAndFlush(buildTeam(readerGroup, "read", false)).getId());

        alpha = new Project();
        alpha.setName("alpha-" + suffix);
        alpha.setOrganization(org);
        alpha = projectRepository.saveAndFlush(alpha);
        createdProjectIds.add(alpha.getId());

        ProjectAccess pa = new ProjectAccess();
        pa.setProject(alpha);
        pa.setName(projectGroup);
        pa.setRole("read");
        createdProjectAccessIds.add(projectAccessRepository.saveAndFlush(pa).getId());

        unassignedWs = createWorkspace("ws-unassigned-" + suffix, null, false);
        alphaWs = createWorkspace("ws-alpha-" + suffix, alpha, false);
        deletedWs = createWorkspace("ws-deleted-" + suffix, alpha, true);

        Access wsAccess = new Access();
        wsAccess.setWorkspace(alphaWs);
        wsAccess.setName(workspaceGroup);
        wsAccess.setRole("custom");
        wsAccess.setManageState(true);
        createdAccessIds.add(accessRepository.saveAndFlush(wsAccess).getId());

        alphaJob = createJob(alphaWs, "alpha-output", "alpha-plan");
        runningStep = new Step();
        runningStep.setJob(alphaJob);
        runningStep.setStepNumber(100);
        runningStep.setName("terraformPlan");
        runningStep.setStatus(JobStatus.running);
        runningStep = stepRepository.saveAndFlush(runningStep);
        deletedWsJob = createJob(deletedWs, "deleted-output", "deleted-plan");
        alphaHistory = createHistory(alphaWs, 1);
        createHistory(alphaWs, 2);
        createHistory(unassignedWs, 1);
    }

    @AfterEach
    void cleanup() {
        createdHistoryIds.forEach(id -> jdbcTemplate.update("DELETE FROM history WHERE id = ?", id));
        createdJobIds.forEach(id -> {
            jdbcTemplate.update("DELETE FROM step WHERE job_id = ?", id);
            jdbcTemplate.update("DELETE FROM job WHERE id = ?", id);
        });
        createdAccessIds.forEach(id -> jdbcTemplate.update("DELETE FROM access WHERE id = ?", id));
        createdProjectAccessIds.forEach(id -> jdbcTemplate.update("DELETE FROM project_access WHERE id = ?", id));
        createdWorkspaceIds.forEach(id -> jdbcTemplate.update("DELETE FROM workspace WHERE id = ?", id));
        createdProjectIds.forEach(id -> jdbcTemplate.update("DELETE FROM project WHERE id = ?", id));
        createdTeamIds.forEach(id -> jdbcTemplate.update("DELETE FROM team WHERE id = ?", id));
        if (org != null && org.getId() != null) {
            jdbcTemplate.update("DELETE FROM organization WHERE id = ?", org.getId());
        }
        createdHistoryIds.clear();
        createdJobIds.clear();
        createdAccessIds.clear();
        createdProjectAccessIds.clear();
        createdWorkspaceIds.clear();
        createdProjectIds.clear();
        createdTeamIds.clear();
    }

    @Test
    void databaseIndexesExist() throws Exception {
        Set<String> indexNames = new HashSet<>();
        try (Connection conn = dataSource.getConnection()) {
            for (String table : List.of("JOB", "ACCESS", "TEAM")) {
                try (ResultSet rs = conn.getMetaData().getIndexInfo(null, null, table, false, false)) {
                    while (rs.next()) {
                        String idx = rs.getString("INDEX_NAME");
                        if (idx != null) {
                            indexNames.add(idx.toLowerCase());
                        }
                    }
                }
            }
        }
        assertThat(indexNames).contains("idx_job_org_deleted_id", "idx_access_name", "idx_team_name");
    }

    @Test
    void workspaceJobAndHistoryPaginateWithoutDistinctAndShareOneRbacLookupSet() {
        sqlRecorder.clear();
        given()
                .headers("Authorization", "Bearer " + generatePAT(adminGroup))
                .when()
                .get("/api/v1/organization/" + org.getId()
                        + "/workspace?include=job,history&page[size]=10&sort=-lastJobDate"
                        + "&fields[workspace]=name,job,history&fields[job]=status&fields[history]=serial")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(2));

        List<String> sqls = sqlRecorder.snapshotLower();
        long teamSelects = sqls.stream().filter(s -> s.startsWith("select") && s.contains(" from team ") && s.contains("name in")).count();
        long projectAccessSelects = sqls.stream().filter(s -> s.startsWith("select") && s.contains(" from project_access ")).count();
        long accessSelects = sqls.stream().filter(s -> s.startsWith("select") && s.contains(" from access ")).count();

        assertThat(teamSelects).as("team lookups per compound request").isLessThanOrEqualTo(1);
        assertThat(projectAccessSelects).as("project_access lookups per compound request").isLessThanOrEqualTo(1);
        assertThat(accessSelects).as("access lookups per compound request").isLessThanOrEqualTo(1);
        assertThat(sqls.stream()
                .filter(s -> s.startsWith("select") && (s.contains(" from workspace ") || s.contains(" from job ") || s.contains(" from history ")))
                .noneMatch(s -> s.startsWith("select distinct")))
                .as("No SELECT DISTINCT on paginated workspace/job/history queries")
                .isTrue();

        // Job default page cap must remain 500 (no @Paginate override on Job), and direct pagination works on Job and History.
        given()
                .headers("Authorization", "Bearer " + generatePAT(adminGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + alphaWs.getId() + "/job?page[totals]")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("meta.page.limit", equalTo(500));

        given()
                .headers("Authorization", "Bearer " + generatePAT(adminGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + alphaWs.getId() + "/job?page[size]=1&sort=-id")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(1));

        given()
                .headers("Authorization", "Bearer " + generatePAT(adminGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + alphaWs.getId() + "/history?page[size]=1&sort=-serial")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(1))
                .body("data[0].attributes.serial", equalTo(2));
    }

    @Test
    void enforcesInternalTokensSuperuserSoftDeleteAndHistoryStatePrecedence() {
        // Superuser hides jobs of soft-deleted workspaces.
        List<String> superuserJobIds = given()
                .headers("Authorization", "Bearer " + generatePAT("TERRAKUBE_ADMIN"))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/job")
                .then()
                .statusCode(HttpStatus.OK.value())
                .extract().jsonPath().getList("data.id", String.class);
        assertThat(superuserJobIds).contains(String.valueOf(alphaJob.getId()))
                .doesNotContain(String.valueOf(deletedWsJob.getId()));

        // EXECUTOR_SERVICE can still read its bound job with workspace: null when workspace is soft-deleted (P9).
        String execSvcToken = signInternalToken("TerrakubeInternal (EXECUTOR)",
                Map.of("jobId", String.valueOf(deletedWsJob.getId())));
        given()
                .headers("Authorization", "Bearer " + execSvcToken)
                .when()
                .get("/api/v1/organization/" + org.getId() + "/job/" + deletedWsJob.getId())
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.id", equalTo(String.valueOf(deletedWsJob.getId())))
                .body("data.relationships.workspace.data", nullValue());

        // REGISTRY_SERVICE cannot read Job.output or Job.terraformPlan.
        String registryToken = signInternalToken("TerrakubeInternal (REGISTRY)", Map.of());
        given()
                .headers("Authorization", "Bearer " + registryToken)
                .when()
                .get("/api/v1/organization/" + org.getId() + "/job/" + alphaJob.getId())
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.attributes.output", nullValue())
                .body("data.attributes.terraformPlan", nullValue());

        // WORKSPACE_EXECUTOR with active stepId but without jobId reaches JobReadFilter and is denied (403/404).
        String wsExecNoJob = signInternalToken("TerrakubeInternal (TOKEN)",
                Map.of("organizationId", org.getId().toString(),
                        "workspaceId", alphaWs.getId().toString(),
                        "stepId", runningStep.getId().toString()));
        given()
                .headers("Authorization", "Bearer " + wsExecNoJob)
                .when()
                .get("/api/v1/organization/" + org.getId() + "/job/" + alphaJob.getId())
                .then()
                .statusCode(anyOf(equalTo(HttpStatus.FORBIDDEN.value()), equalTo(HttpStatus.NOT_FOUND.value())));

        // History respects canManageState: readerGroup (role=read) sees 0; workspaceGroup (custom, manageState=true) sees alphaWs history.
        given()
                .headers("Authorization", "Bearer " + generatePAT(readerGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + unassignedWs.getId() + "/history")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(0));

        given()
                .headers("Authorization", "Bearer " + generatePAT(workspaceGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + alphaWs.getId() + "/history?page[size]=1&sort=-serial")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(1))
                .body("data[0].attributes.serial", equalTo(2));
    }

    @Test
    void sameRequestOperationsRevocationInvalidatesMemo() {
        // Delete projectAccess and verify a subsequent read in the same atomic JSON:API operations call does not reuse stale memo.
        UUID paId = createdProjectAccessIds.getFirst();
        String atomicBody = """
                {
                  "atomic:operations": [
                    {
                      "op": "remove",
                      "href": "/organization/%s/project/%s/projectAccess/%s"
                    }
                  ]
                }
                """.formatted(org.getId(), alpha.getId(), paId);

        String mediaType = "application/vnd.api+json;ext=\"https://jsonapi.org/ext/atomic\"";
        given()
                .headers("Authorization", "Bearer " + generatePAT(adminGroup),
                        "Content-Type", mediaType,
                        "Accept", mediaType)
                .body(atomicBody)
                .when()
                .post("/api/v1/operations")
                .then()
                .log().ifValidationFails()
                .statusCode(HttpStatus.OK.value());
        createdProjectAccessIds.remove(paId);

        // Immediately afterwards, projectGroup loses access.
        given()
                .headers("Authorization", "Bearer " + generatePAT(projectGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace")
                .then()
                .statusCode(HttpStatus.FORBIDDEN.value());

        // Outsider stays forbidden.
        given()
                .headers("Authorization", "Bearer " + generatePAT(outsiderGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace")
                .then()
                .statusCode(HttpStatus.FORBIDDEN.value());
    }

    private String signInternalToken(String subject, Map<String, Object> extraClaims) {
        SecretKey key = Keys.hmacShaKeyFor(io.jsonwebtoken.io.Decoders.BASE64URL.decode(internalSecret));
        var builder = Jwts.builder()
                .issuer("TerrakubeInternal")
                .subject(subject)
                .issuedAt(Date.from(Instant.now()))
                .expiration(Date.from(Instant.now().plusSeconds(300)));
        extraClaims.forEach(builder::claim);
        return builder.signWith(key).compact();
    }

    private Workspace createWorkspace(String name, Project project, boolean deleted) {
        Workspace ws = new Workspace();
        ws.setName(name);
        ws.setSource("empty");
        ws.setBranch("main");
        ws.setTerraformVersion("1.14.0");
        ws.setOrganization(org);
        ws.setProject(project);
        ws.setDeleted(deleted);
        ws = workspaceRepository.saveAndFlush(ws);
        createdWorkspaceIds.add(ws.getId());
        return ws;
    }

    private Job createJob(Workspace ws, String output, String plan) {
        Job job = new Job();
        job.setOrganization(org);
        job.setWorkspace(ws);
        job.setStatus(JobStatus.completed);
        job.setOutput(output);
        job.setTerraformPlan(plan);
        job = jobRepository.saveAndFlush(job);
        createdJobIds.add(job.getId());
        return job;
    }

    private History createHistory(Workspace ws, int serial) {
        History history = new History();
        history.setWorkspace(ws);
        history.setSerial(serial);
        history.setJobReference(String.valueOf(alphaJob.getId()));
        history.setOutput("state-" + serial);
        history = historyRepository.saveAndFlush(history);
        createdHistoryIds.add(history.getId());
        return history;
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
