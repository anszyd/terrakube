package io.terrakube.api;

import io.restassured.response.Response;
import io.terrakube.api.repository.AccessRepository;
import io.terrakube.api.repository.JobRepository;
import io.terrakube.api.repository.ProjectAccessRepository;
import io.terrakube.api.repository.TagRepository;
import io.terrakube.api.repository.WorkspaceTagRepository;
import io.terrakube.api.rs.tag.Tag;
import io.terrakube.api.rs.ExecutionMode;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.job.JobStatus;
import io.terrakube.api.rs.policy.PolicyComplianceStatus;
import io.terrakube.api.rs.project.Project;
import io.terrakube.api.rs.project.access.ProjectAccess;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.workspace.Workspace;
import io.terrakube.api.rs.workspace.access.Access;
import io.terrakube.api.rs.workspace.tag.WorkspaceTag;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.equalTo;

class WorkspaceFacetSummaryRbacParityTest extends ServerApplicationTests {

    @Autowired private ProjectAccessRepository projectAccessRepository;
    @Autowired private AccessRepository accessRepository;
    @Autowired private JobRepository jobRepository;
    @Autowired private TagRepository tagRepository;
    @Autowired private WorkspaceTagRepository workspaceTagRepository;
    @Autowired private JdbcTemplate jdbcTemplate;

    private Organization org;
    private Project alpha;
    private Project beta;
    private Tag envTag;
    private Tag teamTag;
    private String adminGroup, readerGroup, projGroup, wsGroup, outsiderGroup;
    private final List<Integer> jobIds = new ArrayList<>();
    private final List<UUID> wsIds = new ArrayList<>();
    private final List<UUID> projIds = new ArrayList<>();
    private final List<UUID> tagIds = new ArrayList<>();
    private final List<UUID> teamIds = new ArrayList<>();

    @BeforeEach
    void seed() {
        String s = UUID.randomUUID().toString().substring(0, 8);
        adminGroup = "FACET_ADMIN_" + s;
        readerGroup = "FACET_READER_" + s;
        projGroup = "FACET_PROJ_" + s;
        wsGroup = "FACET_WS_" + s;
        outsiderGroup = "FACET_OUT_" + s;

        org = new Organization();
        org.setName("facet-org-" + s);
        org.setExecutionMode(ExecutionMode.remote);
        org = organizationRepository.saveAndFlush(org);

        teamIds.add(teamRepository.saveAndFlush(team(adminGroup, "admin", true)).getId());
        teamIds.add(teamRepository.saveAndFlush(team(readerGroup, "read", false)).getId());

        alpha = project("Alpha-" + s);
        beta = project("Beta-" + s);
        envTag = createTag("env-" + s);
        teamTag = createTag("team-" + s);

        ProjectAccess pa = new ProjectAccess();
        pa.setName(projGroup);
        pa.setRole("read");
        pa.setProject(alpha);
        projectAccessRepository.saveAndFlush(pa);

        // 1. Unassigned, null status (NeverExecuted), null policy (UNKNOWN), clean
        ws("ws-unassigned-" + s, null, null, null, "clean", false, false, false);
        // 2. Alpha, completed lastJobStatus BUT older waitingApproval job -> counted in waitingApproval AND completed!
        Workspace alphaWait = ws("ws-alpha-wait-" + s, alpha, JobStatus.completed, PolicyComplianceStatus.COMPLIANT, "drifted", true, false, false);
        Job waitJob = new Job();
        waitJob.setOrganization(org);
        waitJob.setWorkspace(alphaWait);
        waitJob.setStatus(JobStatus.waitingApproval);
        waitJob.setTemplateReference("tpl");
        jobIds.add(jobRepository.saveAndFlush(waitJob).getId());
        addTag(alphaWait, envTag.getId().toString(), "prod");
        addTag(alphaWait, teamTag.getId().toString(), "core");
        // 3. Alpha, failed, NON_COMPLIANT, auto-paused
        Workspace alphaFail = ws("ws-alpha-fail-" + s, alpha, JobStatus.failed, PolicyComplianceStatus.NON_COMPLIANT, "clean", true, true, false);
        addTag(alphaFail, envTag.getId().toString(), "prod");
        // 4. Beta shared with wsGroup, running, EXEMPTED
        Workspace betaShared = ws("ws-beta-shared-" + s, beta, JobStatus.running, PolicyComplianceStatus.EXEMPTED, "clean", false, false, false);
        Access wa = new Access();
        wa.setName(wsGroup);
        wa.setRole("read");
        wa.setWorkspace(betaShared);
        accessRepository.saveAndFlush(wa);
        // 5. Deleted workspace (excluded for everyone)
        ws("ws-deleted-" + s, alpha, JobStatus.failed, PolicyComplianceStatus.NON_COMPLIANT, "drifted", true, false, true);
    }

    @AfterEach
    void cleanup() {
        jobIds.forEach(id -> jdbcTemplate.update("DELETE FROM job WHERE id = ?", id));
        wsIds.forEach(id -> {
            jdbcTemplate.update("DELETE FROM workspacetag WHERE workspace_id = ?", id.toString());
            jdbcTemplate.update("DELETE FROM access WHERE workspace_id = ?", id.toString());
            jdbcTemplate.update("DELETE FROM workspace WHERE id = ?", id.toString());
        });
        tagIds.forEach(tagRepository::deleteById);
        projIds.forEach(id -> {
            jdbcTemplate.update("DELETE FROM project_access WHERE project_id = ?", id.toString());
            projectRepository.deleteById(id);
        });
        teamIds.forEach(teamRepository::deleteById);
        if (org != null && org.getId() != null) {
            organizationRepository.deleteById(org.getId());
        }
    }

    @Test
    void enforcesRbacParityCrossFiltersAndMultiTagIntersection() {
        // Superuser sees all 4 non-deleted workspaces
        Response sup = facets(List.of("TERRAKUBE_ADMIN"));
        assertThat(sup.jsonPath().getLong("statusCounts.All")).isEqualTo(4L);
        assertThat(sup.jsonPath().getLong("statusCounts.waitingApproval")).isEqualTo(1L);
        assertThat(sup.jsonPath().getLong("statusCounts.NeverExecuted")).isEqualTo(1L);
        assertThat(sup.jsonPath().getLong("statusCounts.completed")).isEqualTo(1L);
        assertThat(sup.jsonPath().getLong("statusCounts.failed")).isEqualTo(1L);
        assertThat(sup.jsonPath().getLong("statusCounts.running")).isEqualTo(1L);
        assertThat(sup.jsonPath().getLong("statusCounts.drifted")).isEqualTo(1L);
        assertThat(sup.jsonPath().getLong("policyCounts.UNKNOWN")).isEqualTo(1L);
        assertThat(sup.jsonPath().getLong("policyCounts.COMPLIANT")).isEqualTo(1L);
        assertThat(sup.jsonPath().getLong("policyCounts.NON_COMPLIANT")).isEqualTo(1L);
        assertThat(sup.jsonPath().getLong("policyCounts.EXEMPTED")).isEqualTo(1L);
        assertThat(sup.jsonPath().getLong("driftCounts.drifted")).isEqualTo(1L);
        assertThat(sup.jsonPath().getLong("driftCounts.enabled")).isEqualTo(2L);
        assertThat(sup.jsonPath().getLong("driftCounts.auto_paused")).isEqualTo(1L);

        // Org admin sees 4; org reader sees only unassigned (1); project member sees Alpha (2); ws member sees Beta shared (1)
        assertThat(facets(List.of(adminGroup)).jsonPath().getLong("statusCounts.All")).isEqualTo(4L);
        assertThat(facets(List.of(readerGroup)).jsonPath().getLong("statusCounts.All")).isEqualTo(1L);
        assertThat(facets(List.of(projGroup)).jsonPath().getLong("statusCounts.All")).isEqualTo(2L);
        assertThat(facets(List.of(wsGroup)).jsonPath().getLong("statusCounts.All")).isEqualTo(1L);

        // Cross-filter: status=failed leaves policyCounts omitting policyStatus (1 NON_COMPLIANT) while statusCounts omits status (4)
        String adminPat = generatePAT(adminGroup);
        Response cross = given().header("Authorization", "Bearer " + adminPat)
                .queryParam("status", "failed")
                .when().get("/workspaces/v1/organization/" + org.getId() + "/facets");
        cross.then().statusCode(HttpStatus.OK.value());
        assertThat(cross.jsonPath().getLong("statusCounts.All")).isEqualTo(4L);
        assertThat(cross.jsonPath().getLong("policyCounts.All")).isEqualTo(1L);
        assertThat(cross.jsonPath().getLong("policyCounts.NON_COMPLIANT")).isEqualTo(1L);
        assertThat(cross.jsonPath().getLong("driftCounts.auto_paused")).isEqualTo(1L);

        // Multi-tag AND: envTag=prod & teamTag=core matches only alphaWait (1)
        Response tagged = given().header("Authorization", "Bearer " + adminPat)
                .queryParam("tag", envTag.getId() + "=prod")
                .queryParam("tag", teamTag.getId() + "=core")
                .when().get("/workspaces/v1/organization/" + org.getId() + "/facets");
        tagged.then().statusCode(HttpStatus.OK.value());
        assertThat(tagged.jsonPath().getLong("statusCounts.All")).isEqualTo(1L);
        assertThat(tagged.jsonPath().getLong("statusCounts.waitingApproval")).isEqualTo(1L);

        // Outsider & missing org -> 404
        String outsiderPat = generatePAT(outsiderGroup);
        given().header("Authorization", "Bearer " + outsiderPat)
                .when().get("/workspaces/v1/organization/" + org.getId() + "/facets")
                .then().statusCode(HttpStatus.NOT_FOUND.value());
        given().header("Authorization", "Bearer " + outsiderPat)
                .when().get("/workspaces/v1/organization/" + UUID.randomUUID() + "/facets")
                .then().statusCode(HttpStatus.NOT_FOUND.value());

        // Cross-tenant oracle: unauthorized org with valid vs invalid projectId both return 404 Organization not found
        Response validProjOutsider = given().header("Authorization", "Bearer " + outsiderPat)
                .queryParam("projectId", alpha.getId().toString())
                .when().get("/workspaces/v1/organization/" + org.getId() + "/facets");
        validProjOutsider.then().statusCode(HttpStatus.NOT_FOUND.value());
        Response randomProjOutsider = given().header("Authorization", "Bearer " + outsiderPat)
                .queryParam("projectId", UUID.randomUUID().toString())
                .when().get("/workspaces/v1/organization/" + org.getId() + "/facets");
        randomProjOutsider.then().statusCode(HttpStatus.NOT_FOUND.value());
        assertThat(validProjOutsider.jsonPath().getString("detail"))
                .isEqualTo(randomProjOutsider.jsonPath().getString("detail"));

        // Workspace-level member querying a visible project with a 0-match filter must get 200 (All=0), not 404
        given().header("Authorization", "Bearer " + generatePAT(wsGroup))
                .queryParam("projectId", beta.getId().toString())
                .queryParam("search", "definitely-no-match-xyz")
                .when().get("/workspaces/v1/organization/" + org.getId() + "/facets")
                .then().statusCode(HttpStatus.OK.value())
                .body("statusCounts.All", equalTo(0));

        // Project scope denied for unauthorized project
        given().header("Authorization", "Bearer " + generatePAT(projGroup))
                .queryParam("projectId", beta.getId().toString())
                .when().get("/workspaces/v1/organization/" + org.getId() + "/facets")
                .then().statusCode(HttpStatus.NOT_FOUND.value());

        // Internal token rejected (403)
        given().header("Authorization", "Bearer " + generateSystemToken())
                .when().get("/workspaces/v1/organization/" + org.getId() + "/facets")
                .then().statusCode(HttpStatus.FORBIDDEN.value());
    }

    private Response facets(List<String> groups) {
        Response resp = given().header("Authorization", "Bearer " + generatePAT(groups.toArray(String[]::new)))
                .when().get("/workspaces/v1/organization/" + org.getId() + "/facets");
        resp.then().statusCode(HttpStatus.OK.value());
        return resp;
    }

    private Project project(String name) {
        Project p = new Project();
        p.setName(name);
        p.setOrganization(org);
        p = projectRepository.saveAndFlush(p);
        projIds.add(p.getId());
        return p;
    }

    private Team team(String name, String role, boolean flags) {
        Team t = new Team();
        t.setOrganization(org);
        t.setName(name);
        t.setRole(role);
        t.setManageWorkspace(flags);
        t.setManageState(flags);
        t.setManageCollection(flags);
        t.setManageJob(flags);
        t.setManageModule(flags);
        t.setManageProvider(flags);
        t.setManageVcs(flags);
        t.setManageTemplate(flags);
        t.setManagePolicies(flags);
        t.setPlanJob(flags);
        t.setApproveJob(flags);
        t.setDestroyJob(flags);
        return t;
    }

    private Workspace ws(String name, Project p, JobStatus status, PolicyComplianceStatus policy,
                         String drift, boolean enabled, boolean autoPaused, boolean deleted) {
        Workspace w = new Workspace();
        w.setName(name);
        w.setSource("empty");
        w.setBranch("remote-content");
        w.setTerraformVersion("1.9.0");
        w.setOrganization(org);
        w.setProject(p);
        w.setLastJobStatus(status);
        w.setPolicyComplianceStatus(policy);
        w.setDriftStatus(drift);
        w.setDriftDetectionEnabled(enabled);
        w.setDriftAutoPaused(autoPaused);
        w.setDeleted(deleted);
        w = workspaceRepository.saveAndFlush(w);
        jdbcTemplate.update(
                "UPDATE workspace SET drift_status = ?, drift_auto_paused = ? WHERE id = ?",
                drift, autoPaused, w.getId().toString());
        wsIds.add(w.getId());
        return w;
    }

    private Tag createTag(String name) {
        Tag t = new Tag();
        t.setName(name);
        t.setOrganization(org);
        t = tagRepository.saveAndFlush(t);
        tagIds.add(t.getId());
        return t;
    }

    private void addTag(Workspace w, String tagId, String value) {
        WorkspaceTag wt = new WorkspaceTag();
        wt.setWorkspace(w);
        wt.setTagId(tagId);
        wt.setValue(value);
        workspaceTagRepository.saveAndFlush(wt);
    }
}
