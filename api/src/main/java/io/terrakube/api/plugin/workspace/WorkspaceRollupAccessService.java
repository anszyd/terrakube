package io.terrakube.api.plugin.workspace;

import com.yahoo.elide.core.security.User;
import io.terrakube.api.plugin.security.groups.GroupService;
import io.terrakube.api.plugin.security.rbac.RbacService;
import io.terrakube.api.plugin.security.token.InternalTokenClassifier;
import io.terrakube.api.plugin.security.token.InternalTokenType;
import io.terrakube.api.plugin.security.user.AuthenticatedUser;
import io.terrakube.api.repository.OrganizationRepository;
import io.terrakube.api.repository.ProjectRepository;
import io.terrakube.api.repository.TeamRepository;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.project.Project;
import io.terrakube.api.rs.team.Team;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Shared authentication, internal-token rejection, and RBAC scope resolution for aggregate
 * workspace rollup endpoints ({@code /cost/v1} and {@code /workspaces/v1/.../facets}).
 * Organization existence and caller access are always verified before looking up any project id
 * so unauthorized callers cannot probe project existence across tenants.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class WorkspaceRollupAccessService {

    public static final String UNASSIGNED_KEY = "__unassigned__";
    private static final int GROUP_BATCH_SIZE = 500;

    private final OrganizationRepository organizationRepository;
    private final ProjectRepository projectRepository;
    private final TeamRepository teamRepository;
    private final AuthenticatedUser authenticatedUser;
    private final GroupService groupService;
    private final RbacService rbacService;

    public record AccessScope(
            UUID organizationId,
            boolean superUser,
            Set<String> groups,
            boolean hasOrgTeam,
            boolean canManageAllWorkspacesInOrg) {
    }

    public record ResolvedRollupTarget(
            AccessScope scope,
            UUID projectId,
            boolean unassignedOnly,
            Project project) {
    }

    public ResolvedRollupTarget resolve(
            String organizationIdRaw,
            String projectIdRaw,
            Authentication authentication,
            String endpointLabel) {
        if (authentication == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required");
        }
        if (authentication instanceof JwtAuthenticationToken jwt) {
            InternalTokenType tokenType = InternalTokenClassifier.classify(jwt.getTokenAttributes());
            if (tokenType != InternalTokenType.NOT_INTERNAL) {
                log.warn("Rejected internal token {} for {}", tokenType, endpointLabel);
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Internal tokens cannot access " + endpointLabel);
            }
        }

        UUID organizationId = parseUuid(organizationIdRaw, "organizationId");
        String trimmedProjectId = trimToNull(projectIdRaw);
        boolean unassignedOnly = UNASSIGNED_KEY.equals(trimmedProjectId);
        UUID projectId = (!unassignedOnly && trimmedProjectId != null)
                ? parseUuid(trimmedProjectId, "projectId")
                : null;

        Organization organization = organizationRepository.findById(organizationId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found"));

        // Always verify org-level visibility BEFORE querying projectRepository to avoid a cross-tenant oracle.
        AccessScope scope = resolveAccessScope(organization, authentication);

        Project project = projectId == null ? null : projectRepository.findById(projectId)
                .filter(p -> p.getOrganization() != null && organizationId.equals(p.getOrganization().getId()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Project not found"));

        return new ResolvedRollupTarget(scope, projectId, unassignedOnly, project);
    }

    public boolean hasDirectProjectAccess(Project project, AccessScope scope) {
        return project != null && project.getProjectAccess() != null
                && project.getProjectAccess().stream().anyMatch(pa -> scope.groups().contains(pa.getName()));
    }

    private AccessScope resolveAccessScope(Organization organization, Authentication authentication) {
        User elideUser = new User(authentication);
        boolean superUser = authenticatedUser.isSuperUser(elideUser);
        Set<String> resolved = superUser ? Set.of() : groupService.getEffectiveGroups(elideUser);
        Set<String> groups = resolved != null ? resolved : Set.of();
        boolean hasOrgTeam = false;
        boolean canManageAll = false;
        if (!superUser) {
            if (groups.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found");
            }
            List<String> allGroups = List.copyOf(groups);
            List<Team> teams = new ArrayList<>();
            for (int from = 0; from < allGroups.size(); from += GROUP_BATCH_SIZE) {
                List<String> batch = allGroups.subList(from, Math.min(from + GROUP_BATCH_SIZE, allGroups.size()));
                List<Team> batchTeams = teamRepository.findAllByOrganizationIdAndNameIn(organization.getId(), batch);
                if (batchTeams != null) {
                    teams.addAll(batchTeams);
                }
            }
            hasOrgTeam = !teams.isEmpty();
            canManageAll = teams.stream().anyMatch(rbacService::canManageWorkspace);
            if (!hasOrgTeam
                    && !groupService.isMemberWithProjectAccess(elideUser, organization)
                    && !groupService.isMemberWithLimitedAccessV2(elideUser, organization)) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found");
            }
        }
        return new AccessScope(organization.getId(), superUser, groups, hasOrgTeam, canManageAll);
    }

    public static String trimToNull(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    public static UUID parseUuid(String raw, String fieldName) {
        String trimmed = trimToNull(raw);
        if (trimmed == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing " + fieldName);
        }
        try {
            return UUID.fromString(trimmed);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid " + fieldName + " UUID");
        }
    }
}
