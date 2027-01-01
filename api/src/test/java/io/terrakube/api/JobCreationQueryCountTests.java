package io.terrakube.api;

import io.terrakube.api.plugin.announcement.PublicAnnouncementCacheService;
import io.terrakube.api.plugin.scheduler.module.ModuleRefreshPoller;
import io.terrakube.api.plugin.token.login.CliAuthSessionCleanupTask;
import io.terrakube.api.plugin.vcs.provider.azdevops.AzDevOpsPollingService;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.job.JobStatus;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.template.Template;
import io.terrakube.api.rs.workspace.Workspace;
import org.hibernate.resource.jdbc.spi.StatementInspector;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockitoAnnotations;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.hibernate.autoconfigure.HibernatePropertiesCustomizer;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.mockito.Mockito.when;

/**
 * Verifies that creating a {@link Job} via Elide JSON:API does not hydrate {@code Organization.job}
 * or {@code Workspace.job} across historical runs, while preserving all permission checks, owning
 * foreign keys, and read traversals.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "spring.quartz.auto-startup=false")
@Import(JobCreationQueryCountTests.InspectorConfiguration.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class JobCreationQueryCountTests extends ServerApplicationTests {

    private static final String ORGANIZATION_ID = "d9b58bd3-f3fc-4056-a026-1163297e80a8";

    @Autowired
    private SqlRecorder sqlRecorder;

    @TestConfiguration(proxyBeanMethods = false)
    static class InspectorConfiguration {
        @Bean
        SqlRecorder sqlRecorder() {
            return new SqlRecorder();
        }

        @Bean
        HibernatePropertiesCustomizer sqlRecorderCustomizer(SqlRecorder inspector) {
            return properties -> properties.put("hibernate.session_factory.statement_inspector", inspector);
        }
    }

    static class SqlRecorder implements StatementInspector {
        private static final Pattern JOB_SELECT = Pattern.compile("(?i)^\\s*select\\b.*\\bfrom\\s+job\\b");
        private final List<String> statements = new CopyOnWriteArrayList<>();
        private volatile boolean recording;

        @Override
        public String inspect(String sql) {
            if (recording) {
                statements.add(sql);
            }
            return sql;
        }

        void start() {
            statements.clear();
            recording = true;
        }

        List<String> stopAndGet() {
            recording = false;
            return List.copyOf(statements);
        }

        static List<String> jobSelects(List<String> sqls) {
            return sqls.stream().filter(s -> JOB_SELECT.matcher(s).find()).toList();
        }
    }

    @MockitoBean
    private PublicAnnouncementCacheService publicAnnouncementCacheService;

    @MockitoBean
    private ModuleRefreshPoller moduleRefreshPoller;

    @MockitoBean
    private CliAuthSessionCleanupTask cliAuthSessionCleanupTask;

    @MockitoBean
    private AzDevOpsPollingService azDevOpsPollingService;

    private final List<Workspace> seededWorkspaces = new ArrayList<>();
    private final List<Template> seededTemplates = new ArrayList<>();
    private final List<Team> seededTeams = new ArrayList<>();
    private final List<Integer> createdJobIds = new ArrayList<>();

    @BeforeEach
    void setup() {
        MockitoAnnotations.openMocks(this);
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
    }

    @AfterEach
    void cleanup() {
        for (Integer jobId : createdJobIds) {
            stepRepository.deleteAll(stepRepository.findByJobId(jobId));
            jobRepository.findById(jobId).ifPresent(jobRepository::delete);
        }
        createdJobIds.clear();
        for (Workspace workspace : seededWorkspaces) {
            for (Job job : jobRepository.findAllByWorkspaceAndStatusInOrderByIdDesc(
                    workspace, List.of(JobStatus.completed, JobStatus.pending))) {
                stepRepository.deleteAll(stepRepository.findByJobId(job.getId()));
                jobRepository.delete(job);
            }
            workspaceRepository.delete(workspace);
        }
        seededWorkspaces.clear();
        for (Template template : seededTemplates) {
            templateRepository.delete(template);
        }
        seededTemplates.clear();
        if (!seededTeams.isEmpty()) {
            teamRepository.deleteAll(seededTeams);
            seededTeams.clear();
        }
    }

    private String seedJobPlannerToken() {
        Organization organization = organizationRepository.findById(UUID.fromString(ORGANIZATION_ID)).orElseThrow();
        Team team = new Team();
        team.setName("JOB_PERF_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12));
        team.setOrganization(organization);
        team.setRole("admin");
        team.setPlanJob(true);
        team.setApproveJob(true);
        team.setDestroyJob(true);
        team.setManageJob(true);
        team.setManageWorkspace(true);
        team.setManageState(true);
        team.setManageCollection(true);
        team.setManageModule(true);
        team.setManageProvider(true);
        team.setManageVcs(true);
        team.setManageTemplate(true);
        team.setManagePolicies(true);
        team = teamRepository.save(team);
        seededTeams.add(team);
        return generatePAT(team.getName());
    }

    private Workspace seedWorkspaceWithHistoricalJobs(int count) {
        Organization organization = organizationRepository.findById(UUID.fromString(ORGANIZATION_ID)).orElseThrow();
        Workspace workspace = new Workspace();
        workspace.setName("job-create-perf-" + UUID.randomUUID());
        workspace.setSource("empty");
        workspace.setBranch("remote-content");
        workspace.setTerraformVersion("1.14.0");
        workspace.setOrganization(organization);
        workspace = workspaceRepository.save(workspace);
        seededWorkspaces.add(workspace);
        for (int i = 0; i < count; i++) {
            Job job = new Job();
            job.setOrganization(organization);
            job.setWorkspace(workspace);
            job.setStatus(JobStatus.completed);
            jobRepository.save(job);
        }
        return workspace;
    }

    private Template seedPlanTemplate() {
        Organization organization = organizationRepository.findById(UUID.fromString(ORGANIZATION_ID)).orElseThrow();
        Template template = new Template();
        template.setName("job-create-tpl-" + UUID.randomUUID());
        template.setTcl(Base64.getEncoder().encodeToString(
                "flow:\n  - type: \"terraformPlan\"\n    step: 100\n".getBytes(StandardCharsets.UTF_8)));
        template.setOrganization(organization);
        template = templateRepository.save(template);
        seededTemplates.add(template);
        return template;
    }

    @Test
    void postJobUnderOrganizationDoesNotHydrateOrganizationOrWorkspaceJobCollections() {
        Workspace workspace = seedWorkspaceWithHistoricalJobs(10);
        Template template = seedPlanTemplate();
        String token = seedJobPlannerToken();

        String body = """
                {
                  "data": {
                    "type": "job",
                    "attributes": {
                      "templateReference": "%s"
                    },
                    "relationships": {
                      "workspace": {
                        "data": {
                          "type": "workspace",
                          "id": "%s"
                        }
                      }
                    }
                  }
                }
                """.formatted(template.getId(), workspace.getId());

        sqlRecorder.start();
        Integer newJobId;
        List<String> jobSelects;
        try {
            String idStr = given()
                    .headers("Authorization", "Bearer " + token, "Content-Type", "application/vnd.api+json")
                    .body(body)
                    .when()
                    .post("/api/v1/organization/" + ORGANIZATION_ID + "/job")
                    .then()
                    .log().ifValidationFails()
                    .statusCode(HttpStatus.CREATED.value())
                    .extract().path("data.id");
            newJobId = Integer.valueOf(idStr);
            createdJobIds.add(newJobId);
        } finally {
            jobSelects = SqlRecorder.jobSelects(sqlRecorder.stopAndGet());
        }

        assertThat(jobSelects)
                .as("POST /organization/{id}/job must not hydrate Organization.job or Workspace.job")
                .noneMatch(s -> s.toLowerCase().contains("organization_id=?"))
                .noneMatch(s -> s.toLowerCase().contains("workspace_id=?")
                        && !s.toLowerCase().contains("fetch first")
                        && !s.toLowerCase().contains("limit"));

        Job persisted = jobRepository.findById(newJobId).orElseThrow();
        assertThat(persisted.getOrganization().getId().toString()).isEqualTo(ORGANIZATION_ID);
        assertThat(persisted.getWorkspace().getId()).isEqualTo(workspace.getId());

        // Read traversals must still return both the historical jobs and the newly created job.
        given()
                .headers("Authorization", "Bearer " + token)
                .when()
                .get("/api/v1/organization/" + ORGANIZATION_ID + "/workspace/" + workspace.getId() + "?include=job")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("included", hasSize(11));
    }

    @Test
    void postJobUnderWorkspaceDoesNotHydrateOrganizationOrWorkspaceJobCollections() {
        Workspace workspace = seedWorkspaceWithHistoricalJobs(5);
        Template template = seedPlanTemplate();
        String token = seedJobPlannerToken();

        String body = """
                {
                  "data": {
                    "type": "job",
                    "attributes": {
                      "templateReference": "%s"
                    },
                    "relationships": {
                      "organization": {
                        "data": {
                          "type": "organization",
                          "id": "%s"
                        }
                      }
                    }
                  }
                }
                """.formatted(template.getId(), ORGANIZATION_ID);

        sqlRecorder.start();
        Integer newJobId;
        List<String> jobSelects;
        try {
            String idStr = given()
                    .headers("Authorization", "Bearer " + token, "Content-Type", "application/vnd.api+json")
                    .body(body)
                    .when()
                    .post("/api/v1/organization/" + ORGANIZATION_ID + "/workspace/" + workspace.getId() + "/job")
                    .then()
                    .log().ifValidationFails()
                    .statusCode(HttpStatus.CREATED.value())
                    .extract().path("data.id");
            newJobId = Integer.valueOf(idStr);
            createdJobIds.add(newJobId);
        } finally {
            jobSelects = SqlRecorder.jobSelects(sqlRecorder.stopAndGet());
        }

        assertThat(jobSelects)
                .as("POST /organization/{id}/workspace/{id}/job must not hydrate Organization.job or Workspace.job")
                .noneMatch(s -> s.toLowerCase().contains("organization_id=?"))
                .noneMatch(s -> s.toLowerCase().contains("workspace_id=?")
                        && !s.toLowerCase().contains("fetch first")
                        && !s.toLowerCase().contains("limit"));

        Job persisted = jobRepository.findById(newJobId).orElseThrow();
        assertThat(persisted.getOrganization().getId().toString()).isEqualTo(ORGANIZATION_ID);
        assertThat(persisted.getWorkspace().getId()).isEqualTo(workspace.getId());

        // Subsequent read traversals still return historical + newly created jobs.
        given()
                .headers("Authorization", "Bearer " + token)
                .when()
                .get("/api/v1/organization/" + ORGANIZATION_ID + "/workspace/" + workspace.getId() + "?include=job")
                .then()
                .statusCode(HttpStatus.OK.value())
                .body("included", hasSize(6));
    }

    @Test
    void queryCountDoesNotGrowWithHistoricalJobCount() {
        Workspace smallWorkspace = seedWorkspaceWithHistoricalJobs(2);
        Workspace largeWorkspace = seedWorkspaceWithHistoricalJobs(25);
        Template template = seedPlanTemplate();
        String token = seedJobPlannerToken();

        int smallSqlCount = createJobAndCountTotalSql(smallWorkspace, template, token);
        int largeSqlCount = createJobAndCountTotalSql(largeWorkspace, template, token);

        assertThat(largeSqlCount)
                .as("POST /job SQL count must remain O(1) regardless of historical job count")
                .isLessThanOrEqualTo(smallSqlCount + 1);
    }

    private int createJobAndCountTotalSql(Workspace workspace, Template template, String token) {
        String body = """
                {
                  "data": {
                    "type": "job",
                    "attributes": {
                      "templateReference": "%s"
                    },
                    "relationships": {
                      "workspace": {
                        "data": {
                          "type": "workspace",
                          "id": "%s"
                        }
                      }
                    }
                  }
                }
                """.formatted(template.getId(), workspace.getId());

        sqlRecorder.start();
        List<String> statements;
        try {
            String idStr = given()
                    .headers("Authorization", "Bearer " + token, "Content-Type", "application/vnd.api+json")
                    .body(body)
                    .when()
                    .post("/api/v1/organization/" + ORGANIZATION_ID + "/job")
                    .then()
                    .log().ifValidationFails()
                    .statusCode(HttpStatus.CREATED.value())
                    .extract().path("data.id");
            createdJobIds.add(Integer.valueOf(idStr));
        } finally {
            statements = sqlRecorder.stopAndGet();
        }
        return statements.size();
    }

    @Test
    void unauthorizedCallerIsStillDeniedOnPostJob() {
        Workspace workspace = seedWorkspaceWithHistoricalJobs(2);
        Template template = seedPlanTemplate();
        String outsiderToken = generatePAT("UNRELATED_GROUP");

        String body = """
                {
                  "data": {
                    "type": "job",
                    "attributes": {
                      "templateReference": "%s"
                    },
                    "relationships": {
                      "workspace": {
                        "data": {
                          "type": "workspace",
                          "id": "%s"
                        }
                      }
                    }
                  }
                }
                """.formatted(template.getId(), workspace.getId());

        given()
                .headers("Authorization", "Bearer " + outsiderToken, "Content-Type", "application/vnd.api+json")
                .body(body)
                .when()
                .post("/api/v1/organization/" + ORGANIZATION_ID + "/job")
                .then()
                .statusCode(HttpStatus.FORBIDDEN.value());
    }
}
