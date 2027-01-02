package io.terrakube.api.rs.checks.job;

import com.yahoo.elide.core.RequestScope;
import com.yahoo.elide.core.dictionary.EntityDictionary;
import com.yahoo.elide.core.filter.expression.FilterExpression;
import com.yahoo.elide.core.filter.predicates.FalsePredicate;
import com.yahoo.elide.core.filter.predicates.InPredicate;
import com.yahoo.elide.core.security.User;
import com.yahoo.elide.core.type.ClassType;
import io.terrakube.api.plugin.security.groups.GroupService;
import io.terrakube.api.plugin.security.rbac.RbacV2Service;
import io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver;
import io.terrakube.api.plugin.security.token.ExecutorServiceScope;
import io.terrakube.api.plugin.security.user.AuthenticatedUser;
import io.terrakube.api.repository.AccessRepository;
import io.terrakube.api.repository.AccessRepository.WorkspaceAccessGrant;
import io.terrakube.api.repository.JobRepository;
import io.terrakube.api.repository.ProjectAccessRepository;
import io.terrakube.api.repository.ProjectAccessRepository.ProjectAccessGrant;
import io.terrakube.api.repository.TeamRepository;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.project.Project;
import io.terrakube.api.rs.project.access.ProjectAccess;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.workspace.Workspace;
import io.terrakube.api.rs.workspace.access.Access;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class JobReadFilterTest {

    @Test
    void failsClosedForNullNonJwtAndRegistryOrApiInternalTokens() {
        JobReadFilter filter = buildFilter(mock(AuthenticatedUser.class), mock(GroupService.class),
                mock(JobRepository.class), mock(TeamRepository.class),
                mock(ProjectAccessRepository.class), mock(AccessRepository.class));

        RequestScope nullUser = mockScopeWithUser(null);
        assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(Job.class), nullUser));
        assertFalse(filter.applyPredicateToObject(new Job(), null, nullUser));

        RequestScope nonJwt = mockScopeWithUser(new User(() -> "plain"));
        assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(Job.class), nonJwt));
        assertFalse(filter.applyPredicateToObject(new Job(), null, nonJwt));

        for (String sub : List.of("TerrakubeInternal (REGISTRY)", "TerrakubeInternal (API)")) {
            RequestScope internal = mockScopeWithClaims(Map.of("iss", "TerrakubeInternal", "sub", sub));
            assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(Job.class), internal));
            assertFalse(filter.applyPredicateToObject(new Job(), null, internal));
        }
    }

    @Test
    void workspaceExecutorRequiresBothWorkspaceIdAndJobIdAndChecksOrganizationId() {
        UUID orgId = UUID.randomUUID();
        UUID wsId = UUID.randomUUID();
        Job job = job(42, orgId, orgId, wsId, null, false);
        JobReadFilter filter = buildFilter(mock(AuthenticatedUser.class), mock(GroupService.class),
                mock(JobRepository.class), mock(TeamRepository.class),
                mock(ProjectAccessRepository.class), mock(AccessRepository.class));

        RequestScope missingJobId = mockScopeWithClaims(Map.of(
                "iss", "TerrakubeInternal", "workspaceId", wsId.toString()));
        assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(Job.class), missingJobId));
        assertFalse(filter.applyPredicateToObject(job, null, missingJobId));

        RequestScope wrongJobId = mockScopeWithClaims(Map.of(
                "iss", "TerrakubeInternal", "workspaceId", wsId.toString(), "jobId", "999"));
        assertFalse(filter.applyPredicateToObject(job, null, wrongJobId));

        RequestScope wrongOrgId = mockScopeWithClaims(Map.of(
                "iss", "TerrakubeInternal", "organizationId", UUID.randomUUID().toString(),
                "workspaceId", wsId.toString(), "jobId", "42"));
        assertFalse(filter.applyPredicateToObject(job, null, wrongOrgId));

        RequestScope valid = mockScopeWithClaims(Map.of(
                "iss", "TerrakubeInternal", "organizationId", orgId.toString(),
                "workspaceId", wsId.toString(), "jobId", "42"));
        assertTrue(filter.applyPredicateToObject(job, null, valid));
        assertThat(filter.getFilterExpression(ClassType.of(Job.class), valid).toString())
                .contains(wsId.toString()).contains("42").contains(orgId.toString());
    }

    @Test
    void executorServiceFilterDoesNotJoinWorkspaceAndAllowsBoundJob() {
        UUID orgId = UUID.randomUUID();
        UUID wsId = UUID.randomUUID();
        Job bound = job(7, orgId, orgId, wsId, null, true);
        Job other = job(8, orgId, orgId, wsId, null, false);
        JobRepository jobs = mock(JobRepository.class);
        when(jobs.findById(7)).thenReturn(Optional.of(bound));

        JobReadFilter filter = buildFilter(mock(AuthenticatedUser.class), mock(GroupService.class),
                jobs, mock(TeamRepository.class), mock(ProjectAccessRepository.class), mock(AccessRepository.class));
        RequestScope execSvc = mockScopeWithClaims(Map.of(
                "iss", "TerrakubeInternal", "sub", "TerrakubeInternal (EXECUTOR)", "jobId", "7"));

        FilterExpression expr = filter.getFilterExpression(ClassType.of(Job.class), execSvc);
        assertThat(expr).isInstanceOf(InPredicate.class);
        assertThat(expr.toString()).doesNotContain("workspace").contains("7");
        assertTrue(filter.applyPredicateToObject(bound, null, execSvc));
        assertFalse(filter.applyPredicateToObject(other, null, execSvc));
    }

    @Test
    void superuserHidesJobsOfSoftDeletedWorkspaces() {
        UUID orgId = UUID.randomUUID();
        UUID wsId = UUID.randomUUID();
        AuthenticatedUser superUser = mock(AuthenticatedUser.class);
        RequestScope scope = mockScopeWithClaims(Map.of("iss", "https://dex.example/dex", "sub", "root"));
        when(superUser.isSuperUser(scope.getUser())).thenReturn(true);

        JobReadFilter filter = buildFilter(superUser, mock(GroupService.class),
                mock(JobRepository.class), mock(TeamRepository.class),
                mock(ProjectAccessRepository.class), mock(AccessRepository.class));

        FilterExpression expr = filter.getFilterExpression(ClassType.of(Job.class), scope);
        assertThat(expr).isInstanceOf(InPredicate.class);
        assertThat(expr.toString()).contains("workspace.deleted").contains("false");
        assertTrue(filter.applyPredicateToObject(job(1, orgId, orgId, wsId, null, false), null, scope));
        assertFalse(filter.applyPredicateToObject(job(2, orgId, orgId, wsId, null, true), null, scope));
    }

    @Test
    void enforcesPerOrgGroupingAndRejectsMismatchedJobAndWorkspaceOrgs() {
        UUID orgA = UUID.randomUUID();
        UUID orgB = UUID.randomUUID();
        UUID projB = UUID.randomUUID();
        UUID wsB = UUID.randomUUID();
        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScopeWithClaims(Map.of("iss", "https://dex.example/dex", "sub", "user"));
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("MULTI"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any())).thenReturn(List.of(team("MULTI", orgA)));
        when(projectAccess.findGrantsByNameIn(any())).thenReturn(List.of(projectGrant(projB, orgB)));
        when(accessRepo.findGrantsByNameIn(any())).thenReturn(List.of());

        JobReadFilter filter = buildFilter(mock(AuthenticatedUser.class), groups,
                mock(JobRepository.class), teams, projectAccess, accessRepo);

        assertTrue(filter.applyPredicateToObject(job(1, orgA, orgA, UUID.randomUUID(), null, false), null, scope));
        assertTrue(filter.applyPredicateToObject(job(2, orgB, orgB, wsB, projB, false), null, scope));
        assertFalse(filter.applyPredicateToObject(job(3, orgA, orgB, wsB, projB, false), null, scope));
        assertFalse(filter.applyPredicateToObject(job(4, orgB, orgB, UUID.randomUUID(), UUID.randomUUID(), false), null, scope));
    }

    @Test
    void fallsBackToChunkedGroupsWhenBranchExceedsMaxInlinedIds() {
        UUID org1 = UUID.randomUUID();
        UUID org2 = UUID.randomUUID();
        UUID org3 = UUID.randomUUID();
        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScopeWithClaims(Map.of("iss", "https://dex.example/dex", "sub", "user"));
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("BIG"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any())).thenReturn(List.of(
                team("BIG", org1), team("BIG", org2), team("BIG", org3)));
        when(projectAccess.findGrantsByNameIn(any())).thenReturn(List.of());
        when(accessRepo.findGrantsByNameIn(any())).thenReturn(List.of());

        JobReadFilter filter = new JobReadFilter(
                mock(AuthenticatedUser.class), groups, new ExecutorServiceScope(mock(JobRepository.class)),
                new RequestWorkspaceAccessResolver(teams, projectAccess, accessRepo, new RbacV2Service()), 2);

        String rendered = filter.getFilterExpression(ClassType.of(Job.class), scope).toString();
        assertThat(rendered).contains("organization.team.name").contains("workspace.organization.team.name");
    }

    private static JobReadFilter buildFilter(
            AuthenticatedUser authenticatedUser, GroupService groups, JobRepository jobs,
            TeamRepository teams, ProjectAccessRepository projectAccess, AccessRepository accessRepo) {
        return new JobReadFilter(authenticatedUser, groups, new ExecutorServiceScope(jobs),
                new RequestWorkspaceAccessResolver(teams, projectAccess, accessRepo, new RbacV2Service()));
    }

    private static Job job(int id, UUID jobOrgId, UUID wsOrgId, UUID wsId, UUID projId, boolean wsDeleted) {
        Organization jobOrg = new Organization();
        jobOrg.setId(jobOrgId);
        Organization wsOrg = new Organization();
        wsOrg.setId(wsOrgId);
        Workspace ws = new Workspace();
        ws.setId(wsId);
        ws.setOrganization(wsOrg);
        ws.setDeleted(wsDeleted);
        if (projId != null) {
            Project project = new Project();
            project.setId(projId);
            ws.setProject(project);
        }
        Job job = new Job();
        job.setId(id);
        job.setOrganization(jobOrg);
        job.setWorkspace(ws);
        return job;
    }

    private static Team team(String name, UUID orgId) {
        Organization org = new Organization();
        org.setId(orgId);
        Team team = new Team();
        team.setName(name);
        team.setOrganization(org);
        team.setRole("read");
        return team;
    }

    private static ProjectAccessGrant projectGrant(UUID projectId, UUID orgId) {
        return new ProjectAccessGrant() {
            @Override public UUID getProjectId() { return projectId; }
            @Override public UUID getOrganizationId() { return orgId; }
            @Override public String getRole() { return "read"; }
            @Override public boolean isManageState() { return false; }
        };
    }

    private static RequestScope mockScopeWithClaims(Map<String, Object> claims) {
        Jwt jwt = Jwt.withTokenValue("tok").header("alg", "none").claims(c -> c.putAll(claims)).build();
        return mockScopeWithUser(new User(new JwtAuthenticationToken(jwt)));
    }

    private static RequestScope mockScopeWithUser(User user) {
        RequestScope scope = mock(RequestScope.class);
        when(scope.getUser()).thenReturn(user);
        EntityDictionary dict = mock(EntityDictionary.class);
        when(scope.getDictionary()).thenReturn(dict);
        when(dict.getIdFieldName(any())).thenReturn("id");
        Map<Class<?>, String> aliases = Map.of(
                Job.class, "job", Workspace.class, "workspace", Organization.class, "organization",
                Project.class, "project", Team.class, "team",
                ProjectAccess.class, "project_access", Access.class, "access");
        aliases.forEach((cls, alias) -> when(dict.getJsonAliasFor(ClassType.of(cls))).thenReturn(alias));
        for (String attr : List.of("id", "name", "deleted")) {
            when(dict.isAttribute(any(), eq(attr))).thenReturn(true);
        }
        Map<Class<?>, Map<String, Class<?>>> rels = Map.of(
                Job.class, Map.of("organization", Organization.class, "workspace", Workspace.class),
                Workspace.class, Map.of("organization", Organization.class, "project", Project.class, "access", Access.class),
                Organization.class, Map.of("team", Team.class),
                Project.class, Map.of("projectAccess", ProjectAccess.class));
        rels.forEach((owner, fields) -> fields.forEach((name, target) -> {
            when(dict.isRelation(ClassType.of(owner), name)).thenReturn(true);
            when(dict.getType(ClassType.of(owner), name)).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(target));
            when(dict.getParameterizedType(ClassType.of(owner), name)).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(target));
        }));
        when(dict.getType(ClassType.of(Job.class), "id")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(Integer.class));
        when(dict.getParameterizedType(ClassType.of(Job.class), "id")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(Integer.class));
        for (Class<?> cls : List.of(Workspace.class, Organization.class, Project.class, Team.class, ProjectAccess.class, Access.class)) {
            when(dict.getType(ClassType.of(cls), "id")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(UUID.class));
            when(dict.getParameterizedType(ClassType.of(cls), "id")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(UUID.class));
            when(dict.getType(ClassType.of(cls), "name")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(String.class));
            when(dict.getParameterizedType(ClassType.of(cls), "name")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(String.class));
        }
        when(dict.getType(ClassType.of(Workspace.class), "deleted")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(Boolean.class));
        when(dict.getParameterizedType(ClassType.of(Workspace.class), "deleted")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(Boolean.class));
        return scope;
    }
}
