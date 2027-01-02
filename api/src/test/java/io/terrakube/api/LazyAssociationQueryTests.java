package io.terrakube.api;

import io.terrakube.api.plugin.announcement.PublicAnnouncementCacheService;
import io.terrakube.api.plugin.scheduler.drift.DriftCheckService;
import io.terrakube.api.plugin.scheduler.inactive.InactiveJobs;
import io.terrakube.api.plugin.scheduler.inactive.InactiveJobsProperties;
import io.terrakube.api.plugin.scheduler.job.tcl.TclService;
import io.terrakube.api.plugin.scheduler.module.ModuleRefreshPoller;
import io.terrakube.api.plugin.scheduler.spool.SpoolRecoveryService;
import io.terrakube.api.plugin.scheduler.webhook.RepoWebhookSyncScheduler;
import io.terrakube.api.plugin.security.state.StateService;
import io.terrakube.api.plugin.vcs.WebhookService;
import io.terrakube.api.plugin.vcs.provider.github.GitHubWebhookService;
import io.terrakube.api.rs.hooks.webhook.WebhookEventManageHook;
import io.terrakube.api.rs.hooks.webhook.WebhookManageHook;
import io.terrakube.api.rs.webhook.Webhook;
import io.terrakube.api.rs.webhook.WebhookEvent;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.quartz.JobExecutionContext;
import org.quartz.Scheduler;
import org.springframework.beans.factory.config.AutowireCapableBeanFactory;
import org.springframework.test.util.ReflectionTestUtils;
import io.terrakube.api.plugin.token.login.CliAuthSessionCleanupTask;
import io.terrakube.api.plugin.vcs.provider.azdevops.AzDevOpsPollingService;
import io.terrakube.api.repository.SshRepository;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.agent.Agent;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.job.JobStatus;
import io.terrakube.api.rs.job.JobVia;
import io.terrakube.api.rs.job.step.Step;
import io.terrakube.api.rs.project.Project;
import io.terrakube.api.rs.ssh.Ssh;
import io.terrakube.api.rs.ssh.SshType;
import io.terrakube.api.rs.vcs.Vcs;
import io.terrakube.api.rs.vcs.VcsConnectionType;
import io.terrakube.api.rs.vcs.VcsStatus;
import io.terrakube.api.rs.vcs.VcsType;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.template.Template;
import io.terrakube.api.rs.workspace.Workspace;
import org.springframework.jdbc.core.JdbcTemplate;
import org.hibernate.Hibernate;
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
 * Verifies that switching {@code Workspace}.{project,vcs,ssh,agent}, {@code Organization.defaultAgent},
 * {@code Project.defaultAgent}, and {@code Step.job} to {@code FetchType.LAZY} eliminates the multi-table
 * eager join fan-out while preserving GraphQL/JSON:API proxy serialization, non-transactional execution
 * loading ({@code findByIdWithExecutionContext}), and soft-deleted workspace handling.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "spring.quartz.auto-startup=false")
@Import(LazyAssociationQueryTests.InspectorConfiguration.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class LazyAssociationQueryTests extends ServerApplicationTests {

    private static final String ORGANIZATION_ID = "d9b58bd3-f3fc-4056-a026-1163297e80a8";

    @Autowired
    private SqlRecorder sqlRecorder;

    @Autowired
    private SshRepository sshRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private DriftCheckService driftCheckService;
    @Autowired
    private TclService tclService;

    @Autowired
    private StateService stateService;

    @Autowired
    private SpoolRecoveryService spoolRecoveryService;

    @Autowired
    private AutowireCapableBeanFactory beanFactory;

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
    }

    @MockitoBean
    private PublicAnnouncementCacheService publicAnnouncementCacheService;

    @MockitoBean
    private ModuleRefreshPoller moduleRefreshPoller;

    @MockitoBean
    private CliAuthSessionCleanupTask cliAuthSessionCleanupTask;

    @MockitoBean
    private AzDevOpsPollingService azDevOpsPollingService;

    private final List<Step> seededSteps = new ArrayList<>();
    private final List<Job> seededJobs = new ArrayList<>();
    private final List<Workspace> seededWorkspaces = new ArrayList<>();
    private final List<Project> seededProjects = new ArrayList<>();
    private final List<Vcs> seededVcs = new ArrayList<>();
    private final List<Ssh> seededSsh = new ArrayList<>();
    private final List<Agent> seededAgents = new ArrayList<>();
    private final List<Template> seededTemplates = new ArrayList<>();
    private final List<Team> seededTeams = new ArrayList<>();

    @BeforeEach
    void setup() {
        MockitoAnnotations.openMocks(this);
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
    }

    @AfterEach
    void cleanup() {
        Organization org = organizationRepository.findById(UUID.fromString(ORGANIZATION_ID)).orElseThrow();
        if (org.getDefaultAgent() != null && seededAgents.stream().anyMatch(a -> a.getId().equals(org.getDefaultAgent().getId()))) {
            org.setDefaultAgent(null);
            organizationRepository.save(org);
        }
        stepRepository.deleteAll(seededSteps);
        seededSteps.clear();
        for (Job j : seededJobs) {
            jdbcTemplate.update("DELETE FROM step WHERE job_id = ?", j.getId());
            jdbcTemplate.update("DELETE FROM job WHERE id = ?", j.getId());
        }
        seededJobs.clear();
        for (Workspace ws : seededWorkspaces) {
            jdbcTemplate.update("DELETE FROM step WHERE job_id IN (SELECT id FROM job WHERE workspace_id = ?)", ws.getId());
            jdbcTemplate.update("DELETE FROM job WHERE workspace_id = ?", ws.getId());
        }
        workspaceRepository.deleteAll(seededWorkspaces);
        seededWorkspaces.clear();
        templateRepository.deleteAll(seededTemplates);
        seededTemplates.clear();
        teamRepository.deleteAll(seededTeams);
        seededTeams.clear();
        projectRepository.deleteAll(seededProjects);
        seededProjects.clear();
        vcsRepository.deleteAll(seededVcs);
        seededVcs.clear();
        sshRepository.deleteAll(seededSsh);
        seededSsh.clear();
        agentRepository.deleteAll(seededAgents);
        seededAgents.clear();
    }

    private record Fixture(Organization org, Agent orgAgent, Agent wsAgent, Project project,
                           Vcs vcs, Ssh ssh, Workspace workspace, Job job, Step step) {
    }

    private Fixture seedFullGraph() {
        Organization org = organizationRepository.findById(UUID.fromString(ORGANIZATION_ID)).orElseThrow();
        String suffix = UUID.randomUUID().toString().substring(0, 8);

        Agent orgAgent = new Agent();
        orgAgent.setName("lazy-org-agent-" + suffix);
        orgAgent.setUrl("http://org-agent.example.test");
        orgAgent.setOrganization(org);
        orgAgent = agentRepository.save(orgAgent);
        seededAgents.add(orgAgent);
        org.setDefaultAgent(orgAgent);
        org = organizationRepository.save(org);

        Agent wsAgent = new Agent();
        wsAgent.setName("lazy-ws-agent-" + suffix);
        wsAgent.setUrl("http://ws-agent.example.test");
        wsAgent.setOrganization(org);
        wsAgent = agentRepository.save(wsAgent);
        seededAgents.add(wsAgent);

        Project project = new Project();
        project.setName("lazy-project-" + suffix);
        project.setOrganization(org);
        project.setInheritAgent(false);
        project.setDefaultAgent(orgAgent);
        project = projectRepository.save(project);
        seededProjects.add(project);

        Vcs vcs = new Vcs();
        vcs.setName("lazy-vcs-" + suffix);
        vcs.setDescription("lazy test vcs");
        vcs.setVcsType(VcsType.GITHUB);
        vcs.setConnectionType(VcsConnectionType.OAUTH);
        vcs.setStatus(VcsStatus.COMPLETED);
        vcs.setClientId("client-" + suffix);
        vcs.setClientSecret("secret-" + suffix);
        vcs.setOrganization(org);
        vcs = vcsRepository.save(vcs);
        seededVcs.add(vcs);

        Ssh ssh = new Ssh();
        ssh.setName("lazy-ssh-" + suffix);
        ssh.setDescription("lazy test ssh");
        ssh.setPrivateKey("-----BEGIN TEST KEY-----");
        ssh.setSshType(SshType.rsa);
        ssh.setOrganization(org);
        ssh = sshRepository.save(ssh);
        seededSsh.add(ssh);

        Workspace workspace = new Workspace();
        workspace.setName("lazy-ws-" + suffix);
        workspace.setSource("https://github.com/example/repo.git");
        workspace.setBranch("main");
        workspace.setTerraformVersion("1.14.0");
        workspace.setOrganization(org);
        workspace.setProject(project);
        workspace.setVcs(vcs);
        workspace.setSsh(ssh);
        workspace.setInheritAgent(false);
        workspace.setAgent(wsAgent);
        workspace = workspaceRepository.save(workspace);
        seededWorkspaces.add(workspace);

        Job job = new Job();
        job.setOrganization(org);
        job.setWorkspace(workspace);
        job.setStatus(JobStatus.completed);
        job = jobRepository.save(job);
        seededJobs.add(job);

        Step step = new Step();
        step.setJob(job);
        step.setName("terraformPlan");
        step.setStatus(JobStatus.completed);
        step.setStepNumber(100);
        step = stepRepository.save(step);
        seededSteps.add(step);

        return new Fixture(org, orgAgent, wsAgent, project, vcs, ssh, workspace, job, step);
    }

    @Test
    void stepFindByJobIdDoesNotJoinJobOrWorkspaceGraph() {
        Fixture f = seedFullGraph();

        sqlRecorder.start();
        List<Step> steps;
        List<String> sqls;
        try {
            steps = stepRepository.findByJobId(f.job().getId());
        } finally {
            sqls = sqlRecorder.stopAndGet();
        }

        assertThat(sqls).hasSize(1);
        String sql = sqls.getFirst().toLowerCase();
        assertThat(sql)
                .contains("from step")
                .doesNotContain("join workspace")
                .doesNotContain("join organization")
                .doesNotContain("join project")
                .doesNotContain("join vcs")
                .doesNotContain("join ssh")
                .doesNotContain("join agent");
        assertThat(steps).hasSize(1);
        assertThat(Hibernate.isInitialized(steps.getFirst().getJob())).isFalse();
        assertThat(steps.getFirst().getJob().getId()).isEqualTo(f.job().getId());
    }

    @Test
    void jobAndWorkspacePointReadsDoNotEagerJoinProjectVcsSshOrAgent() {
        Fixture f = seedFullGraph();
        String token = generatePAT("TERRAKUBE_ADMIN");

        sqlRecorder.start();
        List<String> repoJobSqls;
        try {
            Job found = jobRepository.findById(f.job().getId()).orElseThrow();
            assertThat(Hibernate.isInitialized(found.getWorkspace().getProject())).isFalse();
            assertThat(Hibernate.isInitialized(found.getWorkspace().getVcs())).isFalse();
            assertThat(Hibernate.isInitialized(found.getWorkspace().getSsh())).isFalse();
            assertThat(Hibernate.isInitialized(found.getWorkspace().getAgent())).isFalse();
            assertThat(Hibernate.isInitialized(found.getOrganization().getDefaultAgent())).isFalse();
        } finally {
            repoJobSqls = sqlRecorder.stopAndGet();
        }

        assertThat(repoJobSqls).hasSize(1);
        assertThat(repoJobSqls.getFirst().toLowerCase())
                .contains("from job")
                .doesNotContain("join project")
                .doesNotContain("join vcs")
                .doesNotContain("join ssh")
                .doesNotContain("join agent");

        sqlRecorder.start();
        List<String> apiJobSqls;
        try {
            given()
                    .headers("Authorization", "Bearer " + token)
                    .when()
                    .get("/api/v1/organization/" + ORGANIZATION_ID + "/job/" + f.job().getId())
                    .then()
                    .statusCode(HttpStatus.OK.value())
                    .body("data.relationships.workspace.data.id", equalTo(f.workspace().getId().toString()));
        } finally {
            apiJobSqls = sqlRecorder.stopAndGet();
        }

        assertThat(apiJobSqls).isNotEmpty();
        assertThat(apiJobSqls.stream().map(String::toLowerCase).toList())
                .as("GET /job/{id} must not eagerly join or query project, vcs, ssh, or agent")
                .allSatisfy(sql -> {
                    assertThat(sql).doesNotContain("join project").doesNotContain("from project");
                    assertThat(sql).doesNotContain("join vcs").doesNotContain("from vcs");
                    assertThat(sql).doesNotContain("join ssh").doesNotContain("from ssh");
                    assertThat(sql).doesNotContain("join agent").doesNotContain("from agent");
                });
    }

    @Test
    void graphQlReturnsRealIdsAndAttributesForLazyAssociationsNeverLiteralNull() {
        Fixture f = seedFullGraph();
        String token = generatePAT("TERRAKUBE_ADMIN");

        String richQuery = """
                {
                  organization(ids: ["%s"]) {
                    edges {
                      node {
                        id
                        defaultAgent { edges { node { id name } } }
                        workspace(ids: ["%s"]) {
                          edges {
                            node {
                              id
                              project { edges { node { id name defaultAgent { edges { node { id name } } } } } }
                              vcs { edges { node { id name } } }
                              ssh { edges { node { id name } } }
                              agent { edges { node { id name } } }
                              job(ids: ["%d"]) {
                                edges {
                                  node {
                                    id
                                    step {
                                      edges {
                                        node {
                                          id
                                          job { edges { node { id status } } }
                                        }
                                      }
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
                """.formatted(ORGANIZATION_ID, f.workspace().getId(), f.job().getId());

        given()
                .headers("Authorization", "Bearer " + token, "Content-Type", "application/json")
                .body(Map.of("query", richQuery))
                .when()
                .post("/graphql/api/v1")
                .then()
                .log().ifValidationFails()
                .statusCode(HttpStatus.OK.value())
                .body("data.organization.edges[0].node.defaultAgent.edges[0].node.id",
                        equalTo(f.orgAgent().getId().toString()))
                .body("data.organization.edges[0].node.defaultAgent.edges[0].node.name",
                        equalTo(f.orgAgent().getName()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.project.edges[0].node.id",
                        equalTo(f.project().getId().toString()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.project.edges[0].node.name",
                        equalTo(f.project().getName()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.project.edges[0].node.defaultAgent.edges[0].node.id",
                        equalTo(f.orgAgent().getId().toString()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.vcs.edges[0].node.id",
                        equalTo(f.vcs().getId().toString()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.vcs.edges[0].node.name",
                        equalTo(f.vcs().getName()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.ssh.edges[0].node.id",
                        equalTo(f.ssh().getId().toString()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.ssh.edges[0].node.name",
                        equalTo(f.ssh().getName()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.agent.edges[0].node.id",
                        equalTo(f.wsAgent().getId().toString()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.agent.edges[0].node.name",
                        equalTo(f.wsAgent().getName()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.job.edges[0].node.step.edges[0].node.job.edges[0].node.id",
                        equalTo(String.valueOf(f.job().getId())))
                .body("data.organization.edges[0].node.workspace.edges[0].node.job.edges[0].node.step.edges[0].node.job.edges[0].node.status",
                        equalTo("completed"));

        String idOnlyQuery = """
                { organization(ids: ["%s"]) { edges { node {
                  id defaultAgent { edges { node { id } } }
                  workspace(ids: ["%s"]) { edges { node {
                    id project { edges { node { id } } } vcs { edges { node { id } } }
                    ssh { edges { node { id } } } agent { edges { node { id } } }
                    job(ids: ["%d"]) { edges { node { id step { edges { node { id job { edges { node { id } } } } } } } } }
                  } } }
                } } } }
                """.formatted(ORGANIZATION_ID, f.workspace().getId(), f.job().getId());
        given().headers("Authorization", "Bearer " + token, "Content-Type", "application/json")
                .body(Map.of("query", idOnlyQuery)).when().post("/graphql/api/v1").then().log().ifValidationFails()
                .statusCode(HttpStatus.OK.value())
                .body("data.organization.edges[0].node.defaultAgent.edges[0].node.id", equalTo(f.orgAgent().getId().toString()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.project.edges[0].node.id", equalTo(f.project().getId().toString()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.vcs.edges[0].node.id", equalTo(f.vcs().getId().toString()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.ssh.edges[0].node.id", equalTo(f.ssh().getId().toString()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.agent.edges[0].node.id", equalTo(f.wsAgent().getId().toString()))
                .body("data.organization.edges[0].node.workspace.edges[0].node.job.edges[0].node.step.edges[0].node.job.edges[0].node.id", equalTo(String.valueOf(f.job().getId())));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/api/v1/organization/%s/job",
            "/api/v1/organization/%s/workspace/%s/job",
            "/api/v1/organization/%s/job?include=workspace"
    })
    void postJobNeverHydratesOrganizationOrWorkspaceJobCollections(String pathTemplate) {
        Fixture f = seedFullGraph();
        Team planner = new Team();
        planner.setName("JOB_PERF_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12));
        planner.setOrganization(f.org());
        planner.setRole("admin");
        planner.setPlanJob(true);
        planner.setApproveJob(true);
        planner.setDestroyJob(true);
        planner.setManageJob(true);
        planner.setManageWorkspace(true);
        planner.setManageState(true);
        planner.setManageCollection(true);
        planner.setManageModule(true);
        planner.setManageProvider(true);
        planner.setManageVcs(true);
        planner.setManageTemplate(true);
        planner.setManagePolicies(true);
        planner = teamRepository.save(planner);
        seededTeams.add(planner);
        Template template = new Template();
        template.setName("job-create-tpl-" + UUID.randomUUID());
        template.setTcl(java.util.Base64.getEncoder().encodeToString(
                "flow:\n  - type: \"terraformPlan\"\n    step: 100\n".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        template.setOrganization(f.org());
        template = templateRepository.save(template);
        seededTemplates.add(template);
        String token = generatePAT(planner.getName());
        for (int i = 0; i < 4; i++) {
            Job hist = new Job();
            hist.setOrganization(f.org());
            hist.setWorkspace(f.workspace());
            hist.setStatus(JobStatus.completed);
            seededJobs.add(jobRepository.save(hist));
        }

        String path = pathTemplate.contains("%s/workspace/%s")
                ? pathTemplate.formatted(ORGANIZATION_ID, f.workspace().getId())
                : pathTemplate.formatted(ORGANIZATION_ID);
        Map<String, Object> relationships = pathTemplate.contains("%s/workspace/%s")
                ? Map.of(
                        "organization", Map.of("data", Map.of("type", "organization", "id", ORGANIZATION_ID)),
                        "workspace", Map.of("data", Map.of("type", "workspace", "id", f.workspace().getId().toString())))
                : Map.of("workspace", Map.of("data", Map.of("type", "workspace", "id", f.workspace().getId().toString())));
        Map<String, Object> body = Map.of("data", Map.of(
                "type", "job",
                "attributes", Map.of("templateReference", template.getId().toString()),
                "relationships", relationships));

        sqlRecorder.start();
        Integer createdId;
        List<String> sqls;
        try {
            var response = given()
                    .headers("Authorization", "Bearer " + token, "Content-Type", "application/vnd.api+json")
                    .body(body)
                    .when()
                    .post(path)
                    .then()
                    .log().ifValidationFails()
                    .statusCode(HttpStatus.CREATED.value())
                    .body("data.relationships.workspace.data.id", equalTo(f.workspace().getId().toString()))
                    .body("data.relationships.organization.data.id", equalTo(ORGANIZATION_ID));
            createdId = Integer.valueOf(response.extract().path("data.id"));
        } finally {
            sqls = sqlRecorder.stopAndGet();
        }
        jobRepository.findById(createdId).ifPresent(seededJobs::add);

        assertThat(sqls.stream().map(String::toLowerCase).toList())
                .as("POST %s must never hydrate Organization.job or Workspace.job", path)
                .noneMatch(sql -> sql.startsWith("select") && sql.contains(" from job ")
                        && (sql.contains("organization_id=") || sql.contains("workspace_id=")));
    }

    @Test
    void lazyProxyRegressionsInStateServiceSpoolRecoveryAndWebhookHooksAreFixed() {
        Fixture f = seedFullGraph();

        // 1. StateService.isStepWriteAuthorized returns false (not EntityNotFoundException) for soft-deleted Job.
        Job softDeleted = new Job();
        softDeleted.setOrganization(f.org());
        softDeleted.setWorkspace(f.workspace());
        softDeleted.setStatus(JobStatus.completed);
        softDeleted.setDeleted(true);
        softDeleted = jobRepository.save(softDeleted);
        Step orphanStep = new Step();
        orphanStep.setJob(softDeleted);
        orphanStep.setName("terraformApply");
        orphanStep.setStatus(JobStatus.completed);
        orphanStep.setStepNumber(100);
        orphanStep = stepRepository.save(orphanStep);
        assertThat(stateService.isStepWriteAuthorized(orphanStep.getId())).isFalse();
        stepRepository.deleteById(orphanStep.getId());
        jdbcTemplate.update("DELETE FROM job WHERE id = ?", softDeleted.getId());

        // 2. SpoolRecoveryService.recoverStep reloads uninitialized Step.job proxy via findByIdWithJob.
        Step detachedStep = stepRepository.findByJobId(f.job().getId()).getFirst();
        assertThat(Hibernate.isInitialized(detachedStep.getJob())).isFalse();
        assertThat(spoolRecoveryService.recoverStep(detachedStep)).isFalse();

        // 3. WebhookEventManageHook and WebhookManageHook DELETE hydrate detached Workspace.vcs proxies.
        Workspace detachedWs = workspaceRepository.findById(f.workspace().getId()).orElseThrow();
        assertThat(Hibernate.isInitialized(detachedWs.getVcs())).isFalse();
        Webhook wh = new Webhook();
        wh.setId(UUID.randomUUID());
        wh.setWorkspace(detachedWs);
        wh.setMigratedV2(true);
        WebhookEvent event = new WebhookEvent();
        event.setWebhook(wh);

        RepoWebhookSyncScheduler syncScheduler = org.mockito.Mockito.mock(RepoWebhookSyncScheduler.class);
        WebhookEventManageHook eventHook = new WebhookEventManageHook();
        beanFactory.autowireBean(eventHook);
        ReflectionTestUtils.setField(eventHook, "repoWebhookSyncScheduler", syncScheduler);
        eventHook.execute(com.yahoo.elide.annotation.LifeCycleHookBinding.Operation.CREATE,
                com.yahoo.elide.annotation.LifeCycleHookBinding.TransactionPhase.POSTCOMMIT,
                event, null, java.util.Optional.empty());
        org.mockito.Mockito.verify(syncScheduler).scheduleSync(org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.eq(detachedWs.getId().toString()));

        WebhookManageHook manageHook = new WebhookManageHook();
        beanFactory.autowireBean(manageHook);
        ReflectionTestUtils.setField(manageHook, "repoWebhookSyncScheduler", syncScheduler);
        ReflectionTestUtils.setField(manageHook, "webhookService", org.mockito.Mockito.mock(WebhookService.class));
        manageHook.execute(com.yahoo.elide.annotation.LifeCycleHookBinding.Operation.DELETE,
                com.yahoo.elide.annotation.LifeCycleHookBinding.TransactionPhase.POSTCOMMIT,
                wh, null, java.util.Optional.empty());
        org.mockito.Mockito.verify(syncScheduler, org.mockito.Mockito.times(2))
                .scheduleSync(org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.eq(detachedWs.getId().toString()));

        // 4. InactiveJobs hydrates detached Workspace.vcs before invoking VCS commit status update.
        Job detachedJob = jobRepository.findById(f.job().getId()).orElseThrow();
        detachedJob.setStatus(JobStatus.pending);
        detachedJob.setVia(JobVia.GITHUB.getValue());
        detachedJob.setCreatedDate(new java.util.Date(System.currentTimeMillis() - 10 * 3600_000L));
        assertThat(Hibernate.isInitialized(detachedJob.getWorkspace().getVcs())).isFalse();
        GitHubWebhookService ghMock = org.mockito.Mockito.mock(GitHubWebhookService.class);
        JobExecutionContext ctxMock = org.mockito.Mockito.mock(JobExecutionContext.class);
        Scheduler schedulerMock = org.mockito.Mockito.mock(Scheduler.class);
        when(ctxMock.getScheduler()).thenReturn(schedulerMock);
        InactiveJobs inactiveJobs = new InactiveJobs(
                org.mockito.Mockito.mock(io.terrakube.api.plugin.vcs.provider.gitlab.GitLabWebhookService.class),
                jobRepository,
                org.mockito.Mockito.mock(io.terrakube.api.plugin.metrics.JobOutcomeMetrics.class),
                redisTemplate,
                ghMock,
                org.mockito.Mockito.mock(io.terrakube.api.plugin.vcs.provider.azdevops.AzDevOpsWebhookService.class),
                stepRepository,
                new InactiveJobsProperties(),
                org.mockito.Mockito.mock(io.terrakube.api.plugin.scheduler.JobStatusChangeService.class),
                null);
        // Directly invoke closeExpiredJob to verify lazy VCS hydration without Redis lease setup.
        org.springframework.util.ReflectionUtils.doWithMethods(InactiveJobs.class, m -> {
            if ("closeExpiredJob".equals(m.getName())) {
                m.setAccessible(true);
                org.springframework.util.ReflectionUtils.invokeMethod(m, inactiveJobs,
                        detachedJob, new InactiveJobsProperties.Expiry(JobStatus.failed, "timeout"), ctxMock);
            }
        });
        org.mockito.Mockito.verify(ghMock).sendCommitStatus(org.mockito.ArgumentMatchers.any(Job.class),
                org.mockito.ArgumentMatchers.eq(JobStatus.failed), org.mockito.ArgumentMatchers.isNull());
    }

    @Test
    void findByIdWithExecutionContextInitializesFullGraphOutsideTransaction() {
        Fixture f = seedFullGraph();

        Job loaded = jobRepository.findByIdWithExecutionContext(f.job().getId()).orElseThrow();

        assertThat(Hibernate.isInitialized(loaded.getOrganization())).isTrue();
        assertThat(Hibernate.isInitialized(loaded.getOrganization().getDefaultAgent())).isTrue();
        assertThat(Hibernate.isInitialized(loaded.getWorkspace())).isTrue();
        assertThat(Hibernate.isInitialized(loaded.getWorkspace().getProject())).isTrue();
        assertThat(Hibernate.isInitialized(loaded.getWorkspace().getProject().getDefaultAgent())).isTrue();
        assertThat(Hibernate.isInitialized(loaded.getWorkspace().getVcs())).isTrue();
        assertThat(Hibernate.isInitialized(loaded.getWorkspace().getSsh())).isTrue();
        assertThat(Hibernate.isInitialized(loaded.getWorkspace().getAgent())).isTrue();

        assertThat(loaded.getOrganization().getDefaultAgent().getUrl()).isEqualTo(f.orgAgent().getUrl());
        assertThat(loaded.getWorkspace().getProject().getDefaultAgent().getUrl()).isEqualTo(f.orgAgent().getUrl());
        assertThat(loaded.getWorkspace().getVcs().getVcsType()).isEqualTo(VcsType.GITHUB);
        assertThat(loaded.getWorkspace().getSsh().getSshType()).isEqualTo(SshType.rsa);
        assertThat(loaded.getWorkspace().getAgent().getUrl()).isEqualTo(f.wsAgent().getUrl());
        Job pending = new Job();
        pending.setOrganization(f.org());
        pending.setWorkspace(f.workspace());
        pending.setStatus(JobStatus.pending);
        pending.setTcl(java.util.Base64.getEncoder().encodeToString("flow:\n  - type: \"terraformPlan\"\n    step: 100\n".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        pending = jobRepository.save(pending);
        seededJobs.add(pending);
        Job configured = tclService.initJobConfiguration(pending);
        seededSteps.addAll(stepRepository.findByJobId(pending.getId()));
        assertThat(Hibernate.isInitialized(configured.getWorkspace().getAgent())).isTrue();
        assertThat(configured.getWorkspace().getAgent().getDispatchMode()).isNotNull();
        assertThat(Hibernate.isInitialized(configured.getWorkspace().getProject())).isTrue();
        assertThat(Hibernate.isInitialized(configured.getWorkspace().getVcs())).isTrue();
    }

    @Test
    void softDeletedWorkspaceStillReadsBackAsNullOnJobWithoutEntityNotFound() {
        Fixture f = seedFullGraph();
        Workspace ws = workspaceRepository.findById(f.workspace().getId()).orElseThrow();
        ws.setProject(null);
        ws.setVcs(null);
        ws.setSsh(null);
        ws.setAgent(null);
        ws.setDeleted(true);
        workspaceRepository.save(ws);
        seededWorkspaces.remove(f.workspace());

        Job loaded = jobRepository.findByIdWithExecutionContext(f.job().getId()).orElseThrow();
        assertThat(loaded.getWorkspace()).isNull();

        Job plainLoaded = jobRepository.findById(f.job().getId()).orElseThrow();
        assertThat(plainLoaded.getWorkspace()).isNull();

        // Keep step/job rows out of @AfterEach entity deletion since workspace is soft-deleted.
        seededSteps.remove(f.step());
        seededJobs.remove(f.job());
    }

    @Test
    void driftAutoRemediateAfterCommitInitializesLazyProjectForInheritedExecutionMode() {
        Fixture f = seedFullGraph();
        f.project().setDefaultExecutionMode("remote");
        projectRepository.save(f.project());
        f.workspace().setInheritExecutionMode(true);
        f.workspace().setDriftDetectionEnabled(true);
        f.workspace().setDriftAutoRemediate(true);
        workspaceRepository.save(f.workspace());

        f.job().setVia(JobVia.WORKSPACE_DRIFT.getValue());
        f.job().setTcl(java.util.Base64.getEncoder().encodeToString(
                "flow:\n  - type: \"terraformPlan\"\n    step: 100\n".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        f.job().setPlanAdd(1);
        f.job().setPlanChange(0);
        f.job().setPlanDestroy(0);
        jobRepository.save(f.job());

        driftCheckService.record(f.job().getId());

        List<Job> remediations = jobRepository.findAllByWorkspaceAndStatusInOrderByIdDesc(
                f.workspace(), List.of(JobStatus.pending));
        seededJobs.addAll(remediations);
        assertThat(remediations).hasSize(1);
        assertThat(remediations.getFirst().getVia()).isEqualTo(JobVia.WORKSPACE_DRIFT_REMEDIATE.getValue());
    }
}
