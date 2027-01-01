package io.terrakube.api;

import com.yahoo.elide.core.RequestScope;
import com.yahoo.elide.core.dictionary.EntityDictionary;
import com.yahoo.elide.core.filter.expression.AndFilterExpression;
import com.yahoo.elide.core.filter.expression.FilterExpression;
import com.yahoo.elide.core.filter.expression.OrFilterExpression;
import com.yahoo.elide.core.filter.predicates.FalsePredicate;
import com.yahoo.elide.core.filter.predicates.InPredicate;
import com.yahoo.elide.core.filter.predicates.IsNullPredicate;
import com.yahoo.elide.core.type.ClassType;
import io.terrakube.api.plugin.security.groups.GroupService;
import io.terrakube.api.plugin.security.rbac.RbacService;
import io.terrakube.api.plugin.security.rbac.RbacV2Service;
import io.terrakube.api.plugin.security.token.ExecutorServiceScope;
import io.terrakube.api.repository.AccessRepository;
import io.terrakube.api.repository.AccessRepository.WorkspaceAccessScope;
import io.terrakube.api.repository.JobRepository;
import io.terrakube.api.repository.ProjectAccessRepository;
import io.terrakube.api.repository.ProjectAccessRepository.ProjectAccessScope;
import io.terrakube.api.repository.TeamRepository;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.checks.workspace.WorkspaceReadFilter;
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
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class WorkspaceReadFilterTest {

    @AfterEach
    void clearRequestContext() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void deniesEmptyGroupsAndHandlesUninitializedRelationships() {
        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScope();
        WorkspaceReadFilter filter = new WorkspaceReadFilter(
                groups, new RbacV2Service(), new ExecutorServiceScope(mock(JobRepository.class)),
                teams, projectAccess, accessRepo);
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of());

        assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(Workspace.class), scope));
        Workspace workspace = new Workspace();
        assertFalse(filter.applyPredicateToObject(workspace, null, scope));

        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("TEAM"));
        assertFalse(filter.applyPredicateToObject(workspace, null, scope));
        workspace.setOrganization(new Organization());
        workspace.setProject(new Project());
        workspace.getProject().setProjectAccess(null);
        assertFalse(filter.applyPredicateToObject(workspace, null, scope));

        ProjectAccess access = new ProjectAccess();
        access.setName("TEAM");
        workspace.getProject().setProjectAccess(List.of(access));
        assertTrue(filter.applyPredicateToObject(workspace, null, scope));
        access.setName("OTHER");
        assertFalse(filter.applyPredicateToObject(workspace, null, scope));

        // Workspace-level access grants view rights regardless of role (read/plan included).
        Access readOnly = new Access();
        readOnly.setName("TEAM");
        readOnly.setRole("read");
        workspace.setAccess(List.of(readOnly));
        assertTrue(filter.applyPredicateToObject(workspace, null, scope));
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
        // Redundant lower-scope grants in the same org must be pruned.
        when(projectAccess.findAccessibleProjectsByNameIn(any()))
                .thenReturn(List.of(projectScope(projectId, orgId)));
        when(accessRepo.findAccessibleWorkspacesByNameIn(any()))
                .thenReturn(List.of(workspaceScope(wsId, orgId, projectId)));

        WorkspaceReadFilter filter = new WorkspaceReadFilter(
                groups, new RbacV2Service(), new ExecutorServiceScope(mock(JobRepository.class)),
                teams, projectAccess, accessRepo);

        FilterExpression expr = filter.getFilterExpression(ClassType.of(Workspace.class), scope);
        assertThat(expr).isInstanceOf(InPredicate.class);
        InPredicate in = (InPredicate) expr;
        assertThat(in.getField()).isEqualTo("id");
        assertThat(in.getPath().getPathElements()).hasSize(2);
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
                .thenReturn(List.of(team("READERS", readOrgId, "read", true))); // role supersedes flag
        when(projectAccess.findAccessibleProjectsByNameIn(any()))
                .thenReturn(List.of(projectScope(projectId, readOrgId)));
        when(accessRepo.findAccessibleWorkspacesByNameIn(any())).thenReturn(List.of(
                workspaceScope(coveredUnassignedWsId, readOrgId, null),
                workspaceScope(coveredProjectWsId, readOrgId, projectId),
                workspaceScope(directWsId, otherOrgId, null)));

        WorkspaceReadFilter filter = new WorkspaceReadFilter(
                groups, new RbacV2Service(), new ExecutorServiceScope(mock(JobRepository.class)),
                teams, projectAccess, accessRepo);

        FilterExpression expr = filter.getFilterExpression(ClassType.of(Workspace.class), scope);
        assertThat(expr).isInstanceOf(OrFilterExpression.class);
        String rendered = expr.toString();
        assertThat(rendered).doesNotContain("team");
        assertThat(rendered).doesNotContain("projectAccess");
        assertThat(rendered).doesNotContain("access");
        assertThat(rendered).contains(readOrgId.toString());
        assertThat(rendered).contains(projectId.toString());
        assertThat(rendered).contains(directWsId.toString());
        assertThat(rendered).doesNotContain(coveredUnassignedWsId.toString());
        assertThat(rendered).doesNotContain(coveredProjectWsId.toString());
    }

    @Test
    void noGrantsReturnsFalsePredicate() {
        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScope();
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("OUTSIDER"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any())).thenReturn(List.of());
        when(projectAccess.findAccessibleProjectsByNameIn(any())).thenReturn(List.of());
        when(accessRepo.findAccessibleWorkspacesByNameIn(any())).thenReturn(List.of());

        WorkspaceReadFilter filter = new WorkspaceReadFilter(
                groups, new RbacV2Service(), new ExecutorServiceScope(mock(JobRepository.class)),
                teams, projectAccess, accessRepo);

        assertInstanceOf(FalsePredicate.class, filter.getFilterExpression(ClassType.of(Workspace.class), scope));
    }

    @Test
    void fallsBackToJoinPredicateOnlyForBranchesExceedingCap() {
        UUID o1 = UUID.randomUUID();
        UUID o2 = UUID.randomUUID();
        UUID o3 = UUID.randomUUID();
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
                team("MANY", o3, "read", false)));
        when(projectAccess.findAccessibleProjectsByNameIn(any()))
                .thenReturn(List.of(projectScope(p1, o3)));
        when(accessRepo.findAccessibleWorkspacesByNameIn(any())).thenReturn(List.of(
                workspaceScope(w1, UUID.randomUUID(), null),
                workspaceScope(w2, UUID.randomUUID(), null),
                workspaceScope(w3, UUID.randomUUID(), null)));

        // Cap = 2: orgs (3 > 2) and workspaces (3 > 2) fall back; projects (1 <= 2) stay direct.
        WorkspaceReadFilter filter = new WorkspaceReadFilter(
                groups, new RbacV2Service(), new ExecutorServiceScope(mock(JobRepository.class)),
                teams, projectAccess, accessRepo, 2);

        FilterExpression expr = filter.getFilterExpression(ClassType.of(Workspace.class), scope);
        String rendered = expr.toString();
        assertThat(rendered).contains("team.name");
        assertThat(rendered).contains("access.name");
        assertThat(rendered).doesNotContain("projectAccess.name");
        assertThat(rendered).contains(p1.toString());
        assertThat(expr).isInstanceOf(OrFilterExpression.class);
        // Ensure nested structure includes IsNullPredicate on project.id in org fallback.
        assertThat(rendered).contains("project.id");
    }

    @Test
    void applyPredicateToObjectShortCircuitsWithoutTouchingCollectionsAndHandlesProxyIds() {
        UUID orgId = UUID.randomUUID();
        UUID projectId = UUID.randomUUID();
        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScope();
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("PROJ_TEAM"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any())).thenReturn(List.of());
        when(projectAccess.findAccessibleProjectsByNameIn(any()))
                .thenReturn(List.of(projectScope(projectId, orgId)));
        when(accessRepo.findAccessibleWorkspacesByNameIn(any())).thenReturn(List.of());

        Workspace ws = mock(Workspace.class);
        Organization org = new Organization();
        org.setId(orgId);
        Project projectProxy = proxyProjectWithId(projectId);
        when(ws.getId()).thenReturn(UUID.randomUUID());
        when(ws.getOrganization()).thenReturn(org);
        when(ws.getProject()).thenReturn(projectProxy);

        WorkspaceReadFilter filter = new WorkspaceReadFilter(
                groups, new RbacV2Service(), new ExecutorServiceScope(mock(JobRepository.class)),
                teams, projectAccess, accessRepo);

        assertTrue(filter.applyPredicateToObject(ws, null, scope));
        verify(ws, never()).getAccess();
        verify(projectProxy, never()).getProjectAccess();
    }

    @Test
    void memoizesPreResolutionWithinOneRequestAndReloadsOnNextRequest() {
        UUID orgId = UUID.randomUUID();
        GroupService groups = mock(GroupService.class);
        TeamRepository teams = mock(TeamRepository.class);
        ProjectAccessRepository projectAccess = mock(ProjectAccessRepository.class);
        AccessRepository accessRepo = mock(AccessRepository.class);
        RequestScope scope = mockScope();
        when(groups.getEffectiveGroups(scope.getUser())).thenReturn(Set.of("ADMINS"));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any()))
                .thenReturn(List.of(team("ADMINS", orgId, "admin", false)));
        when(projectAccess.findAccessibleProjectsByNameIn(any())).thenReturn(List.of());
        when(accessRepo.findAccessibleWorkspacesByNameIn(any())).thenReturn(List.of());

        WorkspaceReadFilter filter = new WorkspaceReadFilter(
                groups, new RbacV2Service(), new ExecutorServiceScope(mock(JobRepository.class)),
                teams, projectAccess, accessRepo);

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
        verify(projectAccess, times(1)).findAccessibleProjectsByNameIn(any());
        verify(accessRepo, times(1)).findAccessibleWorkspacesByNameIn(any());

        // New request must reload fresh grants (zero cross-request caching).
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        when(teams.findAllByNameInAndOrganizationDisabledFalse(any())).thenReturn(List.of());
        assertFalse(filter.applyPredicateToObject(ws, null, scope));
        verify(teams, times(2)).findAllByNameInAndOrganizationDisabledFalse(any());
    }

    private static RequestScope mockScope() {
        RequestScope scope = mock(RequestScope.class);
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

    private static ProjectAccessScope projectScope(UUID projectId, UUID orgId) {
        return new ProjectAccessScope() {
            @Override
            public UUID getProjectId() {
                return projectId;
            }

            @Override
            public UUID getOrganizationId() {
                return orgId;
            }
        };
    }

    private static WorkspaceAccessScope workspaceScope(UUID wsId, UUID orgId, UUID projectId) {
        return new WorkspaceAccessScope() {
            @Override
            public UUID getWorkspaceId() {
                return wsId;
            }

            @Override
            public UUID getOrganizationId() {
                return orgId;
            }

            @Override
            public UUID getProjectId() {
                return projectId;
            }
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
