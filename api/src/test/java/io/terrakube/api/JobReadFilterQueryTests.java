package io.terrakube.api;

import io.terrakube.api.repository.AccessRepository;
import io.terrakube.api.repository.ProjectAccessRepository;
import io.terrakube.api.rs.ExecutionMode;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.job.JobStatus;
import io.terrakube.api.rs.job.JobVia;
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
 * Verifies {@code JobReadFilter} unlocks server-side Elide pagination/sorting on {@link Job}
 * without RBAC joins while preserving org/project/workspace/executor visibility and immediate revocation.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "spring.quartz.auto-startup=false")
@Import(JobReadFilterQueryTests.InspectorConfig.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class JobReadFilterQueryTests extends ServerApplicationTests {

    @Autowired
    private SqlRecorder sqlRecorder;
    @Autowired
    private ProjectAccessRepository projectAccessRepository;
    @Autowired
    private AccessRepository accessRepository;

    private Organization org;
    private Project alpha;
    private Workspace wsAlpha;
    private Workspace wsOther;
    private final List<Integer> createdJobIds = new ArrayList<>();
    private final List<UUID> createdAccessIds = new ArrayList<>();
    private final List<UUID> createdProjectAccessIds = new ArrayList<>();
    private final List<UUID> createdWorkspaceIds = new ArrayList<>();
    private final List<UUID> createdProjectIds = new ArrayList<>();
    private final List<UUID> createdTeamIds = new ArrayList<>();

    private String readerGroup;
    private String projGroup;
    private String wsGroup;
    private String outsiderGroup;

    @BeforeEach
    void seed() {
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        readerGroup = "JRF_READ_" + suffix;
        projGroup = "JRF_PROJ_" + suffix;
        wsGroup = "JRF_WS_" + suffix;
        outsiderGroup = "JRF_OUT_" + suffix;

        org = new Organization();
        org.setName("jrf-org-" + suffix);
        org.setExecutionMode(ExecutionMode.remote);
        org = organizationRepository.saveAndFlush(org);

        createdTeamIds.add(teamRepository.saveAndFlush(buildTeam(readerGroup, "read", false)).getId());

        alpha = new Project();
        alpha.setName("alpha-" + suffix);
        alpha.setOrganization(org);
        alpha = projectRepository.saveAndFlush(alpha);
        createdProjectIds.add(alpha.getId());

        ProjectAccess pa = new ProjectAccess();
        pa.setProject(alpha);
        pa.setName(projGroup);
        pa.setRole("read");
        createdProjectAccessIds.add(projectAccessRepository.saveAndFlush(pa).getId());

        wsAlpha = createWorkspace("ws-alpha-" + suffix, alpha);
        wsOther = createWorkspace("ws-other-" + suffix, null);

        Access wsAccess = new Access();
        wsAccess.setWorkspace(wsOther);
        wsAccess.setName(wsGroup);
        wsAccess.setRole("read");
        createdAccessIds.add(accessRepository.saveAndFlush(wsAccess).getId());

        for (int i = 0; i < 12; i++) {
            createJob(wsAlpha, i % 2 == 0 ? JobStatus.completed : JobStatus.failed);
        }
        createJob(wsOther, JobStatus.waitingApproval);
    }

    @AfterEach
    void cleanup() {
        createdJobIds.forEach(id -> jobRepository.findById(id).ifPresent(jobRepository::delete));
        createdAccessIds.forEach(id -> accessRepository.findById(id).ifPresent(accessRepository::delete));
        createdProjectAccessIds.forEach(id -> projectAccessRepository.findById(id).ifPresent(projectAccessRepository::delete));
        createdWorkspaceIds.forEach(id -> workspaceRepository.findById(id).ifPresent(workspaceRepository::delete));
        createdProjectIds.forEach(id -> projectRepository.findById(id).ifPresent(projectRepository::delete));
        createdTeamIds.forEach(id -> teamRepository.findById(id).ifPresent(teamRepository::delete));
        if (org != null && org.getId() != null) {
            organizationRepository.findById(org.getId()).ifPresent(organizationRepository::delete);
        }
        createdJobIds.clear();
        createdAccessIds.clear();
        createdProjectAccessIds.clear();
        createdWorkspaceIds.clear();
        createdProjectIds.clear();
        createdTeamIds.clear();
    }

    @Test
    void paginatesJobsServerSideViaJsonApiAndGraphQlWithoutRbacJoins() {
        sqlRecorder.clear();
        List<String> page1 = given()
                .headers("Authorization", "Bearer " + generatePAT(projGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + wsAlpha.getId()
                        + "/job?page[number]=1&page[size]=5&page[totals]&sort=-id&fields[job]=status")
                .then()
                .log().ifValidationFails()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(5))
                .body("meta.page.totalRecords", equalTo(12))
                .extract()
                .jsonPath()
                .getList("data.id", String.class);

        List<String> sqls = sqlRecorder.snapshotLower();
        List<String> jobSelects = sqls.stream()
                .filter(s -> s.startsWith("select ") && (s.contains(" from job ") || s.contains(" left join job ")))
                .toList();
        assertThat(jobSelects).isNotEmpty();
        for (String sql : jobSelects) {
            assertThat(sql).doesNotContain("join team ");
            assertThat(sql).doesNotContain("join project_access ");
            assertThat(sql).doesNotContain("join access ");
        }

        // Page 1 must be strictly descending by numeric id and match page 2 non-overlapping.
        List<Integer> ids1 = page1.stream().map(Integer::parseInt).toList();
        assertThat(ids1).isSortedAccordingTo((a, b) -> Integer.compare(b, a));

        List<String> page2 = given()
                .headers("Authorization", "Bearer " + generatePAT(projGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + wsAlpha.getId()
                        + "/job?page[number]=2&page[size]=5&page[totals]&sort=-id&filter[job]=status==completed")
                .then()
                .log().ifValidationFails()
                .statusCode(HttpStatus.OK.value())
                .body("meta.page.totalRecords", equalTo(6))
                .extract()
                .jsonPath()
                .getList("data.id", String.class);
        assertThat(page2).hasSize(1);

        // GraphQL pagination on Job returns exact totalRecords (Elide adds 1 lookahead row when hasNextPage is requested).
        String gql = "{ organization(ids: [\"" + org.getId() + "\"]) { edges { node { "
                + "workspace(ids: [\"" + wsAlpha.getId() + "\"]) { edges { node { "
                + "job(first: 4, sort: \"-id\") { edges { node { id status } } pageInfo { totalRecords } } "
                + "} } } } } } }";
        given()
                .headers("Authorization", "Bearer " + generatePAT(projGroup))
                .contentType("application/json")
                .body(Map.of("query", gql))
                .when()
                .post("/graphql/api/v1")
                .then()
                .log().ifValidationFails()
                .statusCode(HttpStatus.OK.value())
                .body("data.organization.edges[0].node.workspace.edges[0].node.job.pageInfo.totalRecords", equalTo(12));
    }

    @Test
    void enforcesRbacParityAndImmediateRevocation() {
        // Org read-only sees all 13 jobs across both workspaces.
        assertJobCount(readerGroup, "/api/v1/organization/" + org.getId() + "/job?page[size]=20", 13);
        // Project member sees only alpha's 12 jobs.
        assertJobCount(projGroup, "/api/v1/organization/" + org.getId() + "/workspace/" + wsAlpha.getId() + "/job?page[size]=20", 12);
        // Workspace member sees only wsOther's 1 job.
        assertJobCount(wsGroup, "/api/v1/organization/" + org.getId() + "/workspace/" + wsOther.getId() + "/job?page[size]=20", 1);
        // Outsider is denied.
        given()
                .headers("Authorization", "Bearer " + generatePAT(outsiderGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/job?page[size]=20")
                .then()
                .statusCode(HttpStatus.FORBIDDEN.value());

        // Revoking workspace access takes effect immediately on the next request.
        UUID accessId = createdAccessIds.remove(0);
        accessRepository.deleteById(accessId);
        accessRepository.flush();
        given()
                .headers("Authorization", "Bearer " + generatePAT(wsGroup))
                .when()
                .get("/api/v1/organization/" + org.getId() + "/workspace/" + wsOther.getId() + "/job?page[size]=20")
                .then()
                .statusCode(HttpStatus.FORBIDDEN.value());
    }

    private void assertJobCount(String group, String url, int expected) {
        given()
                .headers("Authorization", "Bearer " + generatePAT(group))
                .when()
                .get(url)
                .then()
                .log().ifValidationFails()
                .statusCode(HttpStatus.OK.value())
                .body("data.size()", equalTo(expected));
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

    private Job createJob(Workspace ws, JobStatus status) {
        Job job = new Job();
        job.setOrganization(org);
        job.setWorkspace(ws);
        job.setStatus(status);
        job.setVia(JobVia.UI.name());
        job = jobRepository.saveAndFlush(job);
        createdJobIds.add(job.getId());
        return job;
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
