package io.terrakube.api.rs.checks.history;

import com.yahoo.elide.annotation.SecurityCheck;
import com.yahoo.elide.core.filter.expression.AndFilterExpression;
import com.yahoo.elide.core.filter.expression.FilterExpression;
import com.yahoo.elide.core.filter.predicates.FalsePredicate;
import com.yahoo.elide.core.filter.predicates.FilterPredicate;
import com.yahoo.elide.core.filter.predicates.InPredicate;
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
import io.terrakube.api.rs.workspace.history.History;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.MAX_INLINED_IDS;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.extractId;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.fieldPath;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.orAll;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.parseUuid;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.roleOrCustomFlagExpr;

/**
 * Filter-expression replacement for {@code TeamReadHistory} and {@code ExecutorReadHistory} so
 * Elide enables server-side pagination and sorting on {@link History} while preserving RBAC v2
 * {@code canManageState} precedence and strict internal token scoping.
 */
@SecurityCheck(HistoryReadFilter.RULE)
public class HistoryReadFilter extends FilterExpressionCheck<History> {

    public static final String RULE = "history read filter";

    private final GroupService groupService;
    private final ExecutorServiceScope executorServiceScope;
    private final RequestWorkspaceAccessResolver accessResolver;
    private final int maxInlinedIds;

    @Autowired
    public HistoryReadFilter(
            GroupService groupService,
            ExecutorServiceScope executorServiceScope,
            RequestWorkspaceAccessResolver accessResolver) {
        this(groupService, executorServiceScope, accessResolver, MAX_INLINED_IDS);
    }

    public HistoryReadFilter(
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
                    .<FilterExpression>map(id -> new InPredicate(fieldPath(entityClass, requestScope, "workspace.id"), id))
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

        if (access.stateOrgIds().size() > maxInlinedIds) {
            branches.add(roleOrCustomFlagExpr(entityClass, requestScope, "workspace.organization.team", groups, "manageState"));
        } else if (!access.stateOrgIds().isEmpty()) {
            branches.add(new InPredicate(fieldPath(entityClass, requestScope, "workspace.organization.id"),
                    access.stateOrgIds().toArray()));
        }

        if (access.stateProjectIds().size() > maxInlinedIds) {
            branches.add(roleOrCustomFlagExpr(entityClass, requestScope, "workspace.project.projectAccess", groups, "manageState"));
        } else if (!access.stateProjectIds().isEmpty()) {
            branches.add(new InPredicate(fieldPath(entityClass, requestScope, "workspace.project.id"),
                    access.stateProjectIds().toArray()));
        }

        if (access.stateWorkspaceIds().size() > maxInlinedIds) {
            branches.add(roleOrCustomFlagExpr(entityClass, requestScope, "workspace.access", groups, "manageState"));
        } else if (!access.stateWorkspaceIds().isEmpty()) {
            branches.add(new InPredicate(fieldPath(entityClass, requestScope, "workspace.id"),
                    access.stateWorkspaceIds().toArray()));
        }

        return orAll(branches, fieldPath(entityClass, requestScope, "id"));
    }

    @Override
    public boolean applyPredicateToObject(
            History history, FilterPredicate predicate, RequestScope requestScope) {
        if (history == null || history.getWorkspace() == null || requestScope == null || requestScope.getUser() == null
                || !(requestScope.getUser().getPrincipal() instanceof JwtAuthenticationToken jwt)) {
            return false;
        }
        Map<String, Object> claims = jwt.getTokenAttributes();
        InternalTokenType tokenType = InternalTokenClassifier.classify(claims);
        if (tokenType == InternalTokenType.WORKSPACE_EXECUTOR) {
            return executorMatchesHistory(history, claims);
        }
        if (tokenType == InternalTokenType.EXECUTOR_SERVICE) {
            return executorServiceScope.coversWorkspace(claims, history.getWorkspace().getId());
        }
        if (tokenType != InternalTokenType.NOT_INTERNAL) {
            return false;
        }

        Set<String> groups = groupService.getEffectiveGroups(requestScope.getUser());
        if (groups == null || groups.isEmpty()) {
            return false;
        }

        ResolvedAccessScope access = accessResolver.resolve(groups);
        UUID orgId = extractId(history.getWorkspace().getOrganization(), () -> history.getWorkspace().getOrganization().getId());
        UUID projId = extractId(history.getWorkspace().getProject(), () -> history.getWorkspace().getProject().getId());
        UUID wsId = history.getWorkspace().getId();

        if (orgId != null && access.stateOrgIds().contains(orgId)) {
            return true;
        }
        if (projId != null && access.stateProjectIds().contains(projId)) {
            return true;
        }
        return wsId != null && access.stateWorkspaceIds().contains(wsId);
    }

    private static FilterExpression executorFilter(Type<?> entityClass, RequestScope requestScope, Map<String, Object> claims) {
        UUID wsId = parseUuid(claims.get("workspaceId"));
        if (wsId == null) {
            return new FalsePredicate(fieldPath(entityClass, requestScope, "id"));
        }
        FilterExpression expr = new InPredicate(fieldPath(entityClass, requestScope, "workspace.id"), wsId);
        Object orgIdClaim = claims.get("organizationId");
        if (orgIdClaim != null) {
            UUID orgId = parseUuid(orgIdClaim);
            if (orgId == null) {
                return new FalsePredicate(fieldPath(entityClass, requestScope, "id"));
            }
            expr = new AndFilterExpression(expr,
                    new InPredicate(fieldPath(entityClass, requestScope, "workspace.organization.id"), orgId));
        }
        return expr;
    }

    private static boolean executorMatchesHistory(History history, Map<String, Object> claims) {
        UUID wsId = parseUuid(claims.get("workspaceId"));
        UUID histWsId = history.getWorkspace().getId();
        if (wsId == null || !wsId.equals(histWsId)) {
            return false;
        }
        Object orgIdClaim = claims.get("organizationId");
        if (orgIdClaim != null) {
            UUID expectedOrgId = parseUuid(orgIdClaim);
            UUID actualOrgId = extractId(history.getWorkspace().getOrganization(),
                    () -> history.getWorkspace().getOrganization().getId());
            if (expectedOrgId == null || !expectedOrgId.equals(actualOrgId)) {
                return false;
            }
        }
        return true;
    }
}
