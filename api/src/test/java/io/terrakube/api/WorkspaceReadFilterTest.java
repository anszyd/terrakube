package io.terrakube.api;

import com.yahoo.elide.core.RequestScope;
import com.yahoo.elide.core.dictionary.EntityDictionary;
import com.yahoo.elide.core.filter.expression.FilterExpression;
import com.yahoo.elide.core.filter.expression.OrFilterExpression;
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
import io.terrakube.api.rs.checks.workspace.WorkspaceReadFilter;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.project.Project;
import io.terrakube.api.rs.project.access.ProjectAccess;
import io.terrakube.api.rs.team.Team;
import io.terrakube.api.rs.workspace.Workspace;
import io.terrakube.api.rs.workspace.access.Access;
import org.hibernate.proxy.HibernateProxy;
import org.hibernate.proxy.LazyInitializer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.ArrayList;
import java.util.LinkedHashSet;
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
import static org.mockito.Mockito.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

class WorkspaceReadFilterTest {

    @AfterEach
    void clearRequestContext() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void failsClosedForNullUserNonJwtAndInternalNonExecutorTokens() {
        GroupService groups = mock(GroupService.class);
        WorkspaceReadFilter filter = buildFilter(groups, mock(JobRepository.class),
                mock(TeamRepository.class), mock(ProjectAccessRepository.class), mock(AccessRepository.class));

        RequestScope nullUser = mockScopeWithUser(null);
        assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(Workspace.class), nullUser));
        assertFalse(filter.applyPredicateToObject(new Workspace(), null, nullUser));

        RequestScope nonJwt = mockScopeWithUser(new User(() -> "plain-principal"));
        assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(Workspace.class), nonJwt));
        assertFalse(filter.applyPredicateToObject(new Workspace(), null, nonJwt));

        for (String subject : List.of("TerrakubeInternal (REGISTRY)", "TerrakubeInternal (API)")) {
            RequestScope internal = mockScopeWithClaims(Map.of("iss", "TerrakubeInternal", "sub", subject));
            assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(Workspace.class), internal));
            assertFalse(filter.applyPredicateToObject(new Workspace(), null, internal));
        }
    }

    @Test
    void workspaceExecutorAndExecutorServiceAreScopedStrictly() {
        UUID orgId = UUID.randomUUID();
        UUID wsId = UUID.randomUUID();
        Organization org = new Organization();
        org.setId(orgId);
        Workspace ws = new Workspace();
        ws.setId(wsId);
        ws.setOrganization(org);

        JobRepository jobs = mock(JobRepository.class);
        Job boundJob = new Job();
        boundJob.setId(77);
        boundJob.setWorkspace(ws);
        when(jobs.findById(77)).thenReturn(Optional.of(boundJob));

        WorkspaceReadFilter filter = buildFilter(mock(GroupService.class), jobs,
                mock(TeamRepository.class), mock(ProjectAccessRepository.class), mock(AccessRepository.class));

        RequestScope wsExecValid = mockScopeWithClaims(Map.of(
                "iss", "TerrakubeInternal", "organizationId", orgId.toString(), "workspaceId", wsId.toString()));
        assertTrue(filter.applyPredicateToObject(ws, null, wsExecValid));
        assertThat(filter.getFilterExpression(ClassType.of(Workspace.class), wsExecValid).toString())
                .contains(wsId.toString()).contains(orgId.toString());

        RequestScope wsExecMissing = mockScopeWithClaims(Map.of("iss", "TerrakubeInternal"));
        assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(Workspace.class), wsExecMissing));
        assertFalse(filter.applyPredicateToObject(ws, null, wsExecMissing));

        RequestScope wsExecWrongOrg = mockScopeWithClaims(Map.of(
                "iss", "TerrakubeInternal", "organizationId", UUID.randomUUID().toString(), "workspaceId", wsId.toString()));
        assertFalse(filter.applyPredicateToObject(ws, null, wsExecWrongOrg));

        RequestScope execSvc = mockScopeWithClaims(Map.of(
                "iss", "TerrakubeInternal", "sub", "TerrakubeInternal (EXECUTOR)", "jobId", "77"));
        assertThat(filter.getFilterExpression(ClassType.of(Workspace.class), execSvc)).isInstanceOf(InPredicate.class);
        assertTrue(filter.applyPredicateToObject(ws, null, execSvc));
    }

    @Test
    void orgAdminProducesSingleOrganizationIdPredicateWithoutJoins() {
        UUID orgId = UUID.randomUUID();
        UUID projectId = UUID.randomUUID();
        UUID wsId = UUID.randomUUID();
        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScope();
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("ADMINS"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any()))
                .thenReturn(List.of(team("ADMINS", orgId, "admin", false)));
        when(projectAccess.findGrantsByNameIn(any()))
                .thenReturn(List.of(projectGrant(projectId, orgId, "read", false)));
        when(accessRepo.findGrantsByNameIn(any()))
                .thenReturn(List.of(workspaceGrant(wsId, orgId, projectId, "read", false)));

        WorkspaceReadFilter filter = buildFilter(groups, mock(JobRepository.class), teams, projectAccess, accessRepo);
        FilterExpression expr = filter.getFilterExpression(ClassType.of(Workspace.class), scope);
        assertThat(expr).isInstanceOf(InPredicate.class);
        InPredicate in = (InPredicate) expr;
        assertThat(in.getPath().getPathElements().get(0).getFieldName()).isEqualTo("organization");
        assertThat(in.getValues()).containsExactly(orgId);
    }

    @Test
    void readOnlyProjectAndWorkspaceGrantsProduceDirectColumnPredicates() {
        UUID readOrgId = UUID.randomUUID();
        UUID projectId = UUID.randomUUID();
        UUID otherOrgId = UUID.randomUUID();
        UUID directWsId = UUID.randomUUID();
        UUID coveredUnassignedWsId = UUID.randomUUID();
        UUID coveredProjectWsId = UUID.randomUUID();

        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScope();
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("READERS"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any()))
                .thenReturn(List.of(team("READERS", readOrgId, "read", true)));
        when(projectAccess.findGrantsByNameIn(any()))
                .thenReturn(List.of(projectGrant(projectId, readOrgId, "read", false)));
        when(accessRepo.findGrantsByNameIn(any())).thenReturn(List.of(
                workspaceGrant(coveredUnassignedWsId, readOrgId, null, "read", false),
                workspaceGrant(coveredProjectWsId, readOrgId, projectId, "read", false),
                workspaceGrant(directWsId, otherOrgId, null, "read", false)));

        WorkspaceReadFilter filter = buildFilter(groups, mock(JobRepository.class), teams, projectAccess, accessRepo);
        FilterExpression expr = filter.getFilterExpression(ClassType.of(Workspace.class), scope);
        assertThat(expr).isInstanceOf(OrFilterExpression.class);
        String rendered = expr.toString();
        assertThat(rendered).doesNotContain("team").doesNotContain("projectAccess").doesNotContain("access");
        assertThat(rendered).contains(readOrgId.toString()).contains(projectId.toString()).contains(directWsId.toString());
        assertThat(rendered).doesNotContain(coveredUnassignedWsId.toString()).doesNotContain(coveredProjectWsId.toString());
    }

    @Test
    void fallsBackWithRoleOrCustomFlagSoReadRoleIsNeverOverGranted() {
        UUID o1 = UUID.randomUUID();
        UUID o2 = UUID.randomUUID();
        UUID o3 = UUID.randomUUID();
        UUID o4 = UUID.randomUUID();
        UUID p1 = UUID.randomUUID();
        UUID w1 = UUID.randomUUID();
        UUID w2 = UUID.randomUUID();
        UUID w3 = UUID.randomUUID();

        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScope();
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("MANY"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any())).thenReturn(List.of(
                team("MANY", o1, "admin", false),
                team("MANY", o2, "write", false),
                team("MANY", o3, "custom", true),
                team("MANY", o4, "read", true)));
        when(projectAccess.findGrantsByNameIn(any()))
                .thenReturn(List.of(projectGrant(p1, o4, "read", false)));
        when(accessRepo.findGrantsByNameIn(any())).thenReturn(List.of(
                workspaceGrant(w1, UUID.randomUUID(), null, "read", false),
                workspaceGrant(w2, UUID.randomUUID(), null, "read", false),
                workspaceGrant(w3, UUID.randomUUID(), null, "read", false)));

        WorkspaceReadFilter filter = buildFilter(groups, mock(JobRepository.class), teams, projectAccess, accessRepo, 2);
        FilterExpression expr = filter.getFilterExpression(ClassType.of(Workspace.class), scope);
        String rendered = expr.toString();
        assertThat(rendered).contains("team.name").contains("team.role").contains("manageWorkspace");
        assertThat(rendered).contains("access.name").doesNotContain("projectAccess.name");
        assertThat(rendered).contains(p1.toString()).contains(o4.toString()).contains("project.id");
    }

    @Test
    void batchOrderingAbove500GroupsStillPrunesRedundantGrants() {
        Set<String> manyGroups = new LinkedHashSet<>();
        for (int i = 0; i < 600; i++) {
            manyGroups.add("G_" + i);
        }
        UUID orgId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();
        UUID wsId = UUID.randomUUID();

        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any())).thenAnswer(inv -> {
            List<String> batch = inv.getArgument(0);
            if (batch.contains("G_599")) {
                return List.of(team("G_599", orgId, "admin", true));
            }
            return List.of(team("G_0", orgId, "read", false));
        });
        when(projectAccess.findGrantsByNameIn(any())).thenAnswer(inv -> {
            List<String> batch = inv.getArgument(0);
            return batch.contains("G_0") ? List.of(projectGrant(projId, orgId, "read", false)) : List.of();
        });
        when(accessRepo.findGrantsByNameIn(any())).thenAnswer(inv -> {
            List<String> batch = inv.getArgument(0);
            return batch.contains("G_0") ? List.of(workspaceGrant(wsId, orgId, projId, "read", false)) : List.of();
        });

        RequestWorkspaceAccessResolver resolver = new RequestWorkspaceAccessResolver(
                teams, projectAccess, accessRepo, new RbacV2Service());
        RequestWorkspaceAccessResolver.ResolvedAccessScope resolved = resolver.resolve(manyGroups);
        assertThat(resolved.fullOrgIds()).containsExactly(orgId);
        assertThat(resolved.unassignedOrgIds()).isEmpty();
        assertThat(resolved.projectIds()).isEmpty();
        assertThat(resolved.workspaceIds()).isEmpty();
        verify(teams, times(2)).findAllByNameInAndOrganizationDisabledFalse(any());
        verify(projectAccess, times(2)).findGrantsByNameIn(any());
        verify(accessRepo, times(2)).findGrantsByNameIn(any());
    }

    @Test
    void okShortCircuitsWithoutTouchingCollectionsAndHandlesProxyIds() {
        UUID orgId = UUID.randomUUID();
        UUID projectId = UUID.randomUUID();
        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScope();
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("PROJ_TEAM"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any())).thenReturn(List.of());
        when(projectAccess.findGrantsByNameIn(any()))
                .thenReturn(List.of(projectGrant(projectId, orgId, "read", false)));
        when(accessRepo.findGrantsByNameIn(any())).thenReturn(List.of());

        Workspace ws = mock(Workspace.class);
        Organization org = new Organization();
        org.setId(orgId);
        Project projectProxy = proxyProjectWithId(projectId);
        when(ws.getId()).thenReturn(UUID.randomUUID());
        when(ws.getOrganization()).thenReturn(org);
        when(ws.getProject()).thenReturn(projectProxy);

        WorkspaceReadFilter filter = buildFilter(groups, mock(JobRepository.class), teams, projectAccess, accessRepo);
        assertTrue(filter.applyPredicateToObject(ws, null, scope));
        verify(ws, never()).getAccess();
        verify(projectProxy, never()).getProjectAccess();
    }

    @Test
    void memoizesWithinRequestAndEvictsOnInvalidationAndNextRequest() {
        UUID orgId = UUID.randomUUID();
        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScope();
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("ADMINS"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any()))
                .thenReturn(List.of(team("ADMINS", orgId, "admin", false)));
        when(projectAccess.findGrantsByNameIn(any())).thenReturn(List.of());
        when(accessRepo.findGrantsByNameIn(any())).thenReturn(List.of());

        WorkspaceReadFilter filter = buildFilter(groups, mock(JobRepository.class), teams, projectAccess, accessRepo);
        Workspace ws = new Workspace();
        Organization org = new Organization();
        org.setId(orgId);
        ws.setId(UUID.randomUUID());
        ws.setOrganization(org);

        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        filter.getFilterExpression(ClassType.of(Workspace.class), scope);
        assertTrue(filter.applyPredicateToObject(ws, null, scope));
        assertTrue(filter.applyPredicateToObject(ws, null, scope));
        verify(teams, times(1)).findAllByNameInAndOrganizationDisabledFalse(any());

        RequestWorkspaceAccessResolver.invalidateCurrentRequest();
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any())).thenReturn(List.of());
        assertFalse(filter.applyPredicateToObject(ws, null, scope));
        verify(teams, times(2)).findAllByNameInAndOrganizationDisabledFalse(any());

        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        assertFalse(filter.applyPredicateToObject(ws, null, scope));
        verify(teams, times(3)).findAllByNameInAndOrganizationDisabledFalse(any());
    }

    private static WorkspaceReadFilter buildFilter(
            GroupService groups, JobRepository jobs, TeamRepository teams,
            ProjectAccessRepository projectAccess, AccessRepository accessRepo) {
        return buildFilter(groups, jobs, teams, projectAccess, accessRepo, RequestWorkspaceAccessResolver.MAX_INLINED_IDS);
    }

    private static WorkspaceReadFilter buildFilter(
            GroupService groups, JobRepository jobs, TeamRepository teams,
            ProjectAccessRepository projectAccess, AccessRepository accessRepo, int maxInlinedIds) {
        RequestWorkspaceAccessResolver resolver = new RequestWorkspaceAccessResolver(
                teams, projectAccess, accessRepo, new RbacV2Service());
        return new WorkspaceReadFilter(groups, new ExecutorServiceScope(jobs), resolver, maxInlinedIds);
    }

    private static RequestScope mockScope() {
        return mockScopeWithClaims(Map.of("iss", "https://dex.example/dex", "sub", "user-1"));
    }

    private static RequestScope mockScopeWithClaims(Map<String, Object> claims) {
        Jwt jwt = Jwt.withTokenValue("tok").header("alg", "none").claims(c -> c.putAll(claims)).build();
        return mockScopeWithUser(new User(new JwtAuthenticationToken(jwt)));
    }

    private static RequestScope mockScopeWithUser(User user) {
        RequestScope scope = mock(RequestScope.class);
        when(scope.getUser()).thenReturn(user);
        EntityDictionary dictionary = mock(EntityDictionary.class);
        when(scope.getDictionary()).thenReturn(dictionary);
        when(dictionary.getIdFieldName(any())).thenReturn("id");
        Map<Class<?>, String> aliases = Map.of(
                Workspace.class, "workspace", Organization.class, "organization",
                Project.class, "project", Team.class, "team",
                ProjectAccess.class, "project_access", Access.class, "access");
        aliases.forEach((cls, alias) -> when(dictionary.getJsonAliasFor(ClassType.of(cls))).thenReturn(alias));
        for (String attr : List.of("id", "name", "role", "manageWorkspace")) {
            when(dictionary.isAttribute(any(), eq(attr))).thenReturn(true);
        }
        Map<Class<?>, Map<String, Class<?>>> rels = Map.of(
                Workspace.class, Map.of("organization", Organization.class, "project", Project.class, "access", Access.class),
                Organization.class, Map.of("team", Team.class),
                Project.class, Map.of("projectAccess", ProjectAccess.class));
        rels.forEach((owner, fields) -> fields.forEach((name, target) -> {
            when(dictionary.isRelation(ClassType.of(owner), name)).thenReturn(true);
            when(dictionary.getType(ClassType.of(owner), name)).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(target));
            when(dictionary.getParameterizedType(ClassType.of(owner), name)).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(target));
        }));
        Map<String, Class<?>> attrTypes = Map.of("id", UUID.class, "name", String.class, "role", String.class, "manageWorkspace", Boolean.class);
        for (Class<?> cls : aliases.keySet()) {
            attrTypes.forEach((field, target) -> {
                when(dictionary.getType(ClassType.of(cls), field)).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(target));
                when(dictionary.getParameterizedType(ClassType.of(cls), field)).thenReturn((com.yahoo.elide.core.type.Type) ClassType.of(target));
            });
        }
        return scope;
    }

    private static Team team(String name, UUID orgId, String role, boolean manageWorkspace) {
        Organization org = new Organization();
        org.setId(orgId);
        Team team = new Team();
        team.setName(name);
        team.setOrganization(org);
        team.setRole(role);
        team.setManageWorkspace(manageWorkspace);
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

    private static Project proxyProjectWithId(UUID id) {
        LazyInitializer initializer = mock(LazyInitializer.class);
        when(initializer.getIdentifier()).thenReturn(id);
        Project proxy = mock(Project.class, withSettings().extraInterfaces(HibernateProxy.class));
        when(((HibernateProxy) proxy).getHibernateLazyInitializer()).thenReturn(initializer);
        return proxy;
    }
}
