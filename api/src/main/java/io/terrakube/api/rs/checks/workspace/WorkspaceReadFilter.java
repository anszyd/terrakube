package io.terrakube.api.rs.checks.workspace;

import com.yahoo.elide.annotation.SecurityCheck;
import com.yahoo.elide.core.filter.expression.AndFilterExpression;
import com.yahoo.elide.core.filter.expression.FilterExpression;
import com.yahoo.elide.core.filter.predicates.FalsePredicate;
import com.yahoo.elide.core.filter.predicates.FilterPredicate;
import com.yahoo.elide.core.filter.predicates.InPredicate;
import com.yahoo.elide.core.filter.predicates.IsNullPredicate;
import com.yahoo.elide.core.security.RequestScope;
import com.yahoo.elide.core.security.checks.FilterExpressionCheck;
import com.yahoo.elide.core.type.Type;
import io.terrakube.api.plugin.security.groups.GroupService;
import io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver;
import io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.ResolvedAccessScope;
import io.terrakube.api.plugin.security.token.ExecutorServiceScope;
import io.terrakube.api.plugin.security.token.InternalTokenClassifier;
import io.terrakube.api.plugin.security.token.InternalTokenType;
import io.terrakube.api.rs.workspace.Workspace;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.MAX_INLINED_IDS;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.chunkedInGroups;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.extractId;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.fieldPath;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.orAll;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.parseUuid;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.roleOrCustomFlagExpr;

@SecurityCheck(WorkspaceReadFilter.RULE)
public class WorkspaceReadFilter extends FilterExpressionCheck<Workspace> {

    public static final String RULE = "workspace read filter";

    private final GroupService groupService;
    private final ExecutorServiceScope executorServiceScope;
    private final RequestWorkspaceAccessResolver accessResolver;
    private final int maxInlinedIds;

    @Autowired
    public WorkspaceReadFilter(
            GroupService groupService,
            ExecutorServiceScope executorServiceScope,
            RequestWorkspaceAccessResolver accessResolver) {
        this(groupService, executorServiceScope, accessResolver, MAX_INLINED_IDS);
    }

    public WorkspaceReadFilter(
            GroupService groupService,
            ExecutorServiceScope executorServiceScope,
            RequestWorkspaceAccessResolver accessResolver,
            int maxInlinedIds) {
        this.groupService = groupService;
        this.executorServiceScope = executorServiceScope;
        this.accessResolver = accessResolver;
        this.maxInlinedIds = maxInlinedIds;
    }

    @Override
    public FilterExpression getFilterExpression(Type<?> entityClass, RequestScope requestScope) {
        if (requestScope == null || requestScope.getUser() == null
                || !(requestScope.getUser().getPrincipal() instanceof JwtAuthenticationToken jwt)) {
            return new FalsePredicate(fieldPath(entityClass, requestScope, "id"));
        }
        Map<String, Object> claims = jwt.getTokenAttributes();
        InternalTokenType tokenType = InternalTokenClassifier.classify(claims);
        if (tokenType == InternalTokenType.WORKSPACE_EXECUTOR) {
            return executorFilter(entityClass, requestScope, claims);
        }
        if (tokenType == InternalTokenType.EXECUTOR_SERVICE) {
            return executorServiceScope.boundJob(claims)
                    .map(job -> job.getWorkspace())
                    .map(Workspace::getId)
                    .<FilterExpression>map(id -> new InPredicate(fieldPath(entityClass, requestScope, "id"), id))
                    .orElseGet(() -> new FalsePredicate(fieldPath(entityClass, requestScope, "id")));
        }
        if (tokenType != InternalTokenType.NOT_INTERNAL) {
            return new FalsePredicate(fieldPath(entityClass, requestScope, "id"));
        }

        Set<String> groups = groupService.getEffectiveGroups(requestScope.getUser());
        if (groups == null || groups.isEmpty()) {
            return new FalsePredicate(fieldPath(entityClass, requestScope, "id"));
        }

        ResolvedAccessScope access = accessResolver.resolve(groups);
        List<FilterExpression> branches = new ArrayList<>();

        if (access.fullOrgIds().size() > maxInlinedIds) {
            branches.add(roleOrCustomFlagExpr(entityClass, requestScope, "organization.team", groups, "manageWorkspace"));
        } else if (!access.fullOrgIds().isEmpty()) {
            branches.add(new InPredicate(fieldPath(entityClass, requestScope, "organization.id"),
                    access.fullOrgIds().toArray()));
        }

        if (access.unassignedOrgIds().size() > maxInlinedIds) {
            branches.add(new AndFilterExpression(
                    chunkedInGroups(fieldPath(entityClass, requestScope, "organization.team.name"), groups),
                    new IsNullPredicate(fieldPath(entityClass, requestScope, "project.id"))));
        } else if (!access.unassignedOrgIds().isEmpty()) {
            branches.add(new AndFilterExpression(
                    new InPredicate(fieldPath(entityClass, requestScope, "organization.id"),
                            access.unassignedOrgIds().toArray()),
                    new IsNullPredicate(fieldPath(entityClass, requestScope, "project.id"))));
        }

        if (access.projectIds().size() > maxInlinedIds) {
            branches.add(chunkedInGroups(fieldPath(entityClass, requestScope, "project.projectAccess.name"), groups));
        } else if (!access.projectIds().isEmpty()) {
            branches.add(new InPredicate(fieldPath(entityClass, requestScope, "project.id"),
                    access.projectIds().toArray()));
        }

        if (access.workspaceIds().size() > maxInlinedIds) {
            branches.add(chunkedInGroups(fieldPath(entityClass, requestScope, "access.name"), groups));
        } else if (!access.workspaceIds().isEmpty()) {
            branches.add(new InPredicate(fieldPath(entityClass, requestScope, "id"),
                    access.workspaceIds().toArray()));
        }

        return orAll(branches, fieldPath(entityClass, requestScope, "id"));
    }

    @Override
    public boolean applyPredicateToObject(
            Workspace workspace, FilterPredicate predicate, RequestScope requestScope) {
        if (workspace == null || requestScope == null || requestScope.getUser() == null
                || !(requestScope.getUser().getPrincipal() instanceof JwtAuthenticationToken jwt)) {
            return false;
        }
        Map<String, Object> claims = jwt.getTokenAttributes();
        InternalTokenType tokenType = InternalTokenClassifier.classify(claims);
        if (tokenType == InternalTokenType.WORKSPACE_EXECUTOR) {
            return executorMatchesWorkspace(workspace, claims);
        }
        if (tokenType == InternalTokenType.EXECUTOR_SERVICE) {
            return executorServiceScope.coversWorkspace(claims, workspace.getId());
        }
        if (tokenType != InternalTokenType.NOT_INTERNAL) {
            return false;
        }

        Set<String> groups = groupService.getEffectiveGroups(requestScope.getUser());
        if (groups == null || groups.isEmpty()) {
            return false;
        }

        ResolvedAccessScope access = accessResolver.resolve(groups);
        UUID wsId = workspace.getId();
        UUID orgId = extractId(workspace.getOrganization(), () -> workspace.getOrganization().getId());
        UUID projId = extractId(workspace.getProject(), () -> workspace.getProject().getId());

        if (orgId != null && access.fullOrgIds().contains(orgId)) {
            return true;
        }
        if (orgId != null && projId == null && access.unassignedOrgIds().contains(orgId)) {
            return true;
        }
        if (projId != null && access.projectIds().contains(projId)) {
            return true;
        }
        return wsId != null && access.workspaceIds().contains(wsId);
    }

    private static FilterExpression executorFilter(Type<?> entityClass, RequestScope requestScope, Map<String, Object> claims) {
        UUID wsId = parseUuid(claims.get("workspaceId"));
        if (wsId == null) {
            return new FalsePredicate(fieldPath(entityClass, requestScope, "id"));
        }
        FilterExpression expr = new InPredicate(fieldPath(entityClass, requestScope, "id"), wsId);
        Object orgIdClaim = claims.get("organizationId");
        if (orgIdClaim != null) {
            UUID orgId = parseUuid(orgIdClaim);
            if (orgId == null) {
                return new FalsePredicate(fieldPath(entityClass, requestScope, "id"));
            }
            expr = new AndFilterExpression(expr,
                    new InPredicate(fieldPath(entityClass, requestScope, "organization.id"), orgId));
        }
        return expr;
    }

    private static boolean executorMatchesWorkspace(Workspace workspace, Map<String, Object> claims) {
        UUID wsId = parseUuid(claims.get("workspaceId"));
        if (wsId == null || !wsId.equals(workspace.getId())) {
            return false;
        }
        Object orgIdClaim = claims.get("organizationId");
        if (orgIdClaim != null) {
            UUID expectedOrgId = parseUuid(orgIdClaim);
            UUID actualOrgId = extractId(workspace.getOrganization(), () -> workspace.getOrganization().getId());
            if (expectedOrgId == null || !expectedOrgId.equals(actualOrgId)) {
                return false;
            }
        }
        return true;
    }
}
