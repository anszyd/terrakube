package io.terrakube.api.rs.checks.history;

import com.yahoo.elide.core.RequestScope;
import com.yahoo.elide.core.dictionary.EntityDictionary;
import com.yahoo.elide.core.filter.predicates.FalsePredicate;
import com.yahoo.elide.core.filter.predicates.InPredicate;
import com.yahoo.elide.core.security.User;
import com.yahoo.elide.core.type.ClassType;
import io.terrakube.api.plugin.security.groups.GroupService;
import io.terrakube.api.plugin.security.rbac.RbacV2Service;
import io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver;
import io.terrakube.api.plugin.security.token.ExecutorServiceScope;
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
import io.terrakube.api.rs.workspace.history.History;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class HistoryReadFilterTest {

    @ParameterizedTest
    @CsvSource({
            "organization,admin,false,true", "organization,write,false,true",
            "organization,custom,true,true", "organization,custom,false,false",
            "organization,read,true,false", "organization,plan,true,false",
            "project,admin,false,true", "project,write,false,true",
            "project,custom,true,true", "project,custom,false,false",
            "project,read,true,false", "project,plan,true,false",
            "workspace,admin,false,true", "workspace,write,false,true",
            "workspace,custom,true,true", "workspace,custom,false,false",
            "workspace,read,true,false", "workspace,plan,true,false"
    })
    void enforcesCanManageStatePrecedenceAtEveryGrantLevel(String level, String role, boolean manageState, boolean expected) {
        UUID orgId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();
        UUID wsId = UUID.randomUUID();
        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScopeWithClaims(Map.of("iss", "https://dex.example/dex", "sub", "user"));
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("STATE_TEAM"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any())).thenReturn(
                "organization".equals(level) ? List.of(team("STATE_TEAM", orgId, role, manageState)) : List.of());
        when(projectAccess.findGrantsByNameIn(any())).thenReturn(
                "project".equals(level) ? List.of(projectGrant(projId, orgId, role, manageState)) : List.of());
        when(accessRepo.findGrantsByNameIn(any())).thenReturn(
                "workspace".equals(level) ? List.of(workspaceGrant(wsId, orgId, projId, role, manageState)) : List.of());

        HistoryReadFilter filter = buildFilter(groups, mock(JobRepository.class), teams, projectAccess, accessRepo);
        History history = history(orgId, projId, wsId);
        assertEquals(expected, filter.applyPredicateToObject(history, null, scope));
        if (expected) {
            assertThat(filter.getFilterExpression(ClassType.of(History.class), scope)).isInstanceOf(InPredicate.class);
        } else {
            assertThat(filter.getFilterExpression(ClassType.of(History.class), scope)).isInstanceOf(FalsePredicate.class);
        }
    }

    @Test
    void enforcesInternalTokenTiersAndFailsClosed() {
        UUID orgId = UUID.randomUUID();
        UUID wsId = UUID.randomUUID();
        History history = history(orgId, null, wsId);
        JobRepository jobs = mock(JobRepository.class);
        Job boundJob = new Job();
        boundJob.setId(99);
        boundJob.setWorkspace(history.getWorkspace());
        when(jobs.findById(99)).thenReturn(Optional.of(boundJob));

        HistoryReadFilter filter = buildFilter(mock(GroupService.class), jobs,
                mock(TeamRepository.class), mock(ProjectAccessRepository.class), mock(AccessRepository.class));

        RequestScope nullUser = mockScopeWithUser(null);
        assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(History.class), nullUser));
        assertFalse(filter.applyPredicateToObject(history, null, nullUser));

        RequestScope nonJwt = mockScopeWithUser(new User(() -> "plain"));
        assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(History.class), nonJwt));
        assertFalse(filter.applyPredicateToObject(history, null, nonJwt));

        for (String sub : List.of("TerrakubeInternal (REGISTRY)", "TerrakubeInternal (API)")) {
            RequestScope internal = mockScopeWithClaims(Map.of("iss", "TerrakubeInternal", "sub", sub));
            assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(History.class), internal));
            assertFalse(filter.applyPredicateToObject(history, null, internal));
        }

        RequestScope wsExec = mockScopeWithClaims(Map.of(
                "iss", "TerrakubeInternal", "organizationId", orgId.toString(), "workspaceId", wsId.toString()));
        assertTrue(filter.applyPredicateToObject(history, null, wsExec));
        assertThat(filter.getFilterExpression(ClassType.of(History.class), wsExec).toString())
                .contains(wsId.toString()).contains(orgId.toString());

        RequestScope wsExecWrongOrg = mockScopeWithClaims(Map.of(
                "iss", "TerrakubeInternal", "organizationId", UUID.randomUUID().toString(), "workspaceId", wsId.toString()));
        assertFalse(filter.applyPredicateToObject(history, null, wsExecWrongOrg));

        RequestScope execSvc = mockScopeWithClaims(Map.of(
                "iss", "TerrakubeInternal", "sub", "TerrakubeInternal (EXECUTOR)", "jobId", "99"));
        assertTrue(filter.applyPredicateToObject(history, null, execSvc));
        assertThat(filter.getFilterExpression(ClassType.of(History.class), execSvc).toString()).contains(wsId.toString());
    }

    @Test
    void chunkedFallbackReusesRoleOrCustomFlagExpression() {
        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScopeWithClaims(Map.of("iss", "https://dex.example/dex", "sub", "user"));
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("BIG"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any())).thenReturn(List.of(
                team("BIG", UUID.randomUUID(), "admin", false),
                team("BIG", UUID.randomUUID(), "write", false),
                team("BIG", UUID.randomUUID(), "custom", true)));
        when(projectAccess.findGrantsByNameIn(any())).thenReturn(List.of());
        when(accessRepo.findGrantsByNameIn(any())).thenReturn(List.of());

        HistoryReadFilter filter = new HistoryReadFilter(
                groups, new ExecutorServiceScope(mock(JobRepository.class)),
                new RequestWorkspaceAccessResolver(teams, projectAccess, accessRepo, new RbacV2Service()), 2);

        String rendered = filter.getFilterExpression(ClassType.of(History.class), scope).toString();
        assertThat(rendered).contains("workspace.organization.team.name").contains("manageState");
    }

    private static HistoryReadFilter buildFilter(
            GroupService groups, JobRepository jobs, TeamRepository teams,
            ProjectAccessRepository projectAccess, AccessRepository accessRepo) {
        return new HistoryReadFilter(groups, new ExecutorServiceScope(jobs),
                new RequestWorkspaceAccessResolver(teams, projectAccess, accessRepo, new RbacV2Service()));
    }

    private static History history(UUID orgId, UUID projId, UUID wsId) {
        Organization org = new Organization();
        org.setId(orgId);
        Workspace ws = new Workspace();
        ws.setId(wsId);
        ws.setOrganization(org);
        if (projId != null) {
            Project p = new Project();
            p.setId(projId);
            ws.setProject(p);
        }
        History h = new History();
        h.setId(UUID.randomUUID());
        h.setWorkspace(ws);
        return h;
    }

    private static Team team(String name, UUID orgId, String role, boolean manageState) {
        Organization org = new Organization();
        org.setId(orgId);
        Team team = new Team();
        team.setName(name);
        team.setOrganization(org);
        team.setRole(role);
        team.setManageState(manageState);
        return team;
    }

    private static ProjectAccessGrant projectGrant(UUID projectId, UUID orgId, String role, boolean manageState) {
        return new ProjectAccessGrant() {
            @Override public UUID getProjectId() { return projectId; }
            @Override public UUID getOrganizationId() { return orgId; }
            @Override public String getRole() { return role; }
            @Override public boolean isManageState() { return manageState; }
        };
    }

    private static WorkspaceAccessGrant workspaceGrant(UUID wsId, UUID orgId, UUID projectId, String role, boolean manageState) {
        return new WorkspaceAccessGrant() {
            @Override public UUID getWorkspaceId() { return wsId; }
            @Override public UUID getOrganizationId() { return orgId; }
            @Override public UUID getProjectId() { return projectId; }
            @Override public String getRole() { return role; }
            @Override public boolean isManageState() { return manageState; }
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
                History.class, "history", Workspace.class, "workspace", Organization.class, "organization",
                Project.class, "project", Team.class, "team",
                ProjectAccess.class, "project_access", Access.class, "access");
        aliases.forEach((cls, alias) -> when(dict.getJsonAliasFor(ClassType.of(cls))).thenReturn(alias));
        for (String attr : List.of("id", "name", "role", "manageState")) {
            when(dict.isAttribute(any(), eq(attr))).thenReturn(true);
        }
        Map<Class<?>, Map<String, Class<?>>> rels = Map.of(
                History.class, Map.of("workspace", Workspace.class),
                Workspace.class, Map.of("organization", Organization.class, "project", Project.class, "access", Access.class),
                Organization.class, Map.of("team", Team.class),
                Project.class, Map.of("projectAccess", ProjectAccess.class));
        rels.forEach((owner, fields) -> fields.forEach((name, target) -> {
            when(dict.isRelation(ClassType.of(owner), name)).thenReturn(true);
            when(dict.getType(ClassType.of(owner), name)).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(target));
            when(dict.getParameterizedType(ClassType.of(owner), name)).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(target));
        }));
        for (Class<?> cls : aliases.keySet()) {
            when(dict.getType(ClassType.of(cls), "id")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(UUID.class));
            when(dict.getParameterizedType(ClassType.of(cls), "id")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(UUID.class));
            when(dict.getType(ClassType.of(cls), "name")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(String.class));
            when(dict.getParameterizedType(ClassType.of(cls), "name")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(String.class));
            when(dict.getType(ClassType.of(cls), "role")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(String.class));
            when(dict.getParameterizedType(ClassType.of(cls), "role")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(String.class));
            when(dict.getType(ClassType.of(cls), "manageState")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(Boolean.class));
            when(dict.getParameterizedType(ClassType.of(cls), "manageState")).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(Boolean.class));
        }
        return scope;
    }
}
