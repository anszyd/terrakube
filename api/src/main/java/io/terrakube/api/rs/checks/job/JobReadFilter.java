package io.terrakube.api.rs.checks.job;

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
import io.terrakube.api.plugin.security.user.AuthenticatedUser;
import io.terrakube.api.rs.job.Job;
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
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.parseInt;
import static io.terrakube.api.plugin.security.rbac.RequestWorkspaceAccessResolver.parseUuid;

/**
 * Filter-expression replacement for {@code TeamViewJob}, {@code TeamProjectLimitedViewJob},
 * {@code TeamLimitedViewJob}, and {@code ExecutorReadJob} so Elide enables server-side pagination
 * and sorting on {@link Job} while enforcing fail-closed internal token scoping, cross-org
 * consistency, and superuser hiding of soft-deleted workspace jobs.
 */
@SecurityCheck(JobReadFilter.RULE)
public class JobReadFilter extends FilterExpressionCheck<Job> {

    public static final String RULE = "job read filter";

    private final AuthenticatedUser authenticatedUser;
    private final GroupService groupService;
    private final ExecutorServiceScope executorServiceScope;
    private final RequestWorkspaceAccessResolver accessResolver;
    private final int maxInlinedIds;

    @Autowired
    public JobReadFilter(
            AuthenticatedUser authenticatedUser,
            GroupService groupService,
            ExecutorServiceScope executorServiceScope,
            RequestWorkspaceAccessResolver accessResolver) {
        this(authenticatedUser, groupService, executorServiceScope, accessResolver, MAX_INLINED_IDS);
    }

    public JobReadFilter(
            AuthenticatedUser authenticatedUser,
            GroupService groupService,
            ExecutorServiceScope executorServiceScope,
            RequestWorkspaceAccessResolver accessResolver,
            int maxInlinedIds) {
        this.authenticatedUser = authenticatedUser;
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
            // Do not join workspace: soft-deleted workspace jobs must remain readable as workspace: null by the bound executor.
            return executorServiceScope.boundJob(claims)
                    .map(Job::getId)
                    .<FilterExpression>map(id -> new InPredicate(fieldPath(entityClass, requestScope, "id"), id))
                    .orElseGet(() -> new FalsePredicate(fieldPath(entityClass, requestScope, "id")));
        }
        if (tokenType != InternalTokenType.NOT_INTERNAL) {
            return new FalsePredicate(fieldPath(entityClass, requestScope, "id"));
        }

        if (authenticatedUser != null && authenticatedUser.isSuperUser(requestScope.getUser())) {
            return new InPredicate(fieldPath(entityClass, requestScope, "workspace.deleted"), false);
        }

        Set<String> groups = groupService.getEffectiveGroups(requestScope.getUser());
        if (groups == null || groups.isEmpty()) {
            return new FalsePredicate(fieldPath(entityClass, requestScope, "id"));
        }

        ResolvedAccessScope access = accessResolver.resolve(groups);
        List<FilterExpression> branches = new ArrayList<>();

        // On origin/main, any org Team member (including role="read") may read all jobs in that org.
        if (access.allOrgIds().size() > maxInlinedIds) {
            branches.add(new AndFilterExpression(
                    chunkedInGroups(fieldPath(entityClass, requestScope, "organization.team.name"), groups),
                    chunkedInGroups(fieldPath(entityClass, requestScope, "workspace.organization.team.name"), groups)));
        } else {
            for (UUID orgId : access.allOrgIds()) {
                branches.add(new AndFilterExpression(
                        new InPredicate(fieldPath(entityClass, requestScope, "organization.id"), orgId),
                        new InPredicate(fieldPath(entityClass, requestScope, "workspace.organization.id"), orgId)));
            }
        }

        for (Map.Entry<UUID, Set<UUID>> entry : access.projectsByOrg().entrySet()) {
            UUID orgId = entry.getKey();
            Set<UUID> projIds = entry.getValue();
            FilterExpression orgMatch = new AndFilterExpression(
                    new InPredicate(fieldPath(entityClass, requestScope, "organization.id"), orgId),
                    new InPredicate(fieldPath(entityClass, requestScope, "workspace.organization.id"), orgId));
            FilterExpression projMatch = projIds.size() > maxInlinedIds
                    ? chunkedInGroups(fieldPath(entityClass, requestScope, "workspace.project.projectAccess.name"), groups)
                    : new InPredicate(fieldPath(entityClass, requestScope, "workspace.project.id"), projIds.toArray());
            branches.add(new AndFilterExpression(orgMatch, projMatch));
        }

        for (Map.Entry<UUID, Set<UUID>> entry : access.workspacesByOrg().entrySet()) {
            UUID orgId = entry.getKey();
            Set<UUID> wsIds = entry.getValue();
            FilterExpression orgMatch = new AndFilterExpression(
                    new InPredicate(fieldPath(entityClass, requestScope, "organization.id"), orgId),
                    new InPredicate(fieldPath(entityClass, requestScope, "workspace.organization.id"), orgId));
            FilterExpression wsMatch = wsIds.size() > maxInlinedIds
                    ? chunkedInGroups(fieldPath(entityClass, requestScope, "workspace.access.name"), groups)
                    : new InPredicate(fieldPath(entityClass, requestScope, "workspace.id"), wsIds.toArray());
            branches.add(new AndFilterExpression(orgMatch, wsMatch));
        }

        return orAll(branches, fieldPath(entityClass, requestScope, "id"));
    }

    @Override
    public boolean applyPredicateToObject(
            Job job, FilterPredicate predicate, RequestScope requestScope) {
        if (job == null || requestScope == null || requestScope.getUser() == null
                || !(requestScope.getUser().getPrincipal() instanceof JwtAuthenticationToken jwt)) {
            return false;
        }
        Map<String, Object> claims = jwt.getTokenAttributes();
        InternalTokenType tokenType = InternalTokenClassifier.classify(claims);
        if (tokenType == InternalTokenType.WORKSPACE_EXECUTOR) {
            return executorMatchesJob(job, claims);
        }
        if (tokenType == InternalTokenType.EXECUTOR_SERVICE) {
            return executorServiceScope.boundJob(claims)
                    .map(bound -> bound.getId() == job.getId())
                    .orElse(false);
        }
        if (tokenType != InternalTokenType.NOT_INTERNAL) {
            return false;
        }

        if (job.getWorkspace() == null || job.getWorkspace().isDeleted()) {
            return false;
        }
        if (authenticatedUser != null && authenticatedUser.isSuperUser(requestScope.getUser())) {
            return true;
        }

        UUID jobOrgId = extractId(job.getOrganization(), () -> job.getOrganization().getId());
        UUID wsOrgId = extractId(job.getWorkspace().getOrganization(), () -> job.getWorkspace().getOrganization().getId());
        if (jobOrgId == null || !jobOrgId.equals(wsOrgId)) {
            return false;
        }

        Set<String> groups = groupService.getEffectiveGroups(requestScope.getUser());
        if (groups == null || groups.isEmpty()) {
            return false;
        }

        ResolvedAccessScope access = accessResolver.resolve(groups);
        if (access.allOrgIds().contains(jobOrgId)) {
            return true;
        }
        UUID projId = extractId(job.getWorkspace().getProject(), () -> job.getWorkspace().getProject().getId());
        if (projId != null && access.projectsByOrg().getOrDefault(jobOrgId, Set.of()).contains(projId)) {
            return true;
        }
        UUID wsId = job.getWorkspace().getId();
        return wsId != null && access.workspacesByOrg().getOrDefault(jobOrgId, Set.of()).contains(wsId);
    }

    private static FilterExpression executorFilter(Type<?> entityClass, RequestScope requestScope, Map<String, Object> claims) {
        UUID wsId = parseUuid(claims.get("workspaceId"));
        Integer jobId = parseInt(claims.get("jobId"));
        if (wsId == null || jobId == null) {
            return new FalsePredicate(fieldPath(entityClass, requestScope, "id"));
        }
        FilterExpression expr = new AndFilterExpression(
                new InPredicate(fieldPath(entityClass, requestScope, "workspace.id"), wsId),
                new InPredicate(fieldPath(entityClass, requestScope, "id"), jobId));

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

    private static boolean executorMatchesJob(Job job, Map<String, Object> claims) {
        UUID wsId = parseUuid(claims.get("workspaceId"));
        Integer expectedJobId = parseInt(claims.get("jobId"));
        UUID jobWsId = extractId(job.getWorkspace(), () -> job.getWorkspace().getId());
        if (wsId == null || expectedJobId == null || !wsId.equals(jobWsId) || job.getId() != expectedJobId) {
            return false;
        }
        Object orgIdClaim = claims.get("organizationId");
        if (orgIdClaim != null) {
            UUID expectedOrgId = parseUuid(orgIdClaim);
            UUID jobOrgId = extractId(job.getOrganization(), () -> job.getOrganization().getId());
            if (expectedOrgId == null || !expectedOrgId.equals(jobOrgId)) {
                return false;
            }
        }
        return true;
    }
}
