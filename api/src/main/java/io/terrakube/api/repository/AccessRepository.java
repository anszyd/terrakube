package io.terrakube.api.repository;

import io.terrakube.api.rs.workspace.access.Access;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AccessRepository extends JpaRepository<Access, UUID> {

    Optional<List<Access>> findAllByWorkspaceOrganizationIdAndNameIn(UUID workspaceOrganizationId, List<String> names);

    // Superset projection shared by WorkspaceReadFilter, JobReadFilter, HistoryReadFilter, and DexGroupServiceImpl.
    @Query("SELECT w.id AS workspaceId, o.id AS organizationId, p.id AS projectId, a.role AS role, a.manageState AS manageState " +
            "FROM access a " +
            "JOIN a.workspace w " +
            "JOIN w.organization o " +
            "LEFT JOIN w.project p " +
            "WHERE a.name IN :names AND w.deleted = false AND o.disabled = false")
    List<WorkspaceAccessGrant> findGrantsByNameIn(@Param("names") Collection<String> names);

    interface WorkspaceAccessGrant {
        UUID getWorkspaceId();

        UUID getOrganizationId();

        UUID getProjectId();

        String getRole();

        boolean isManageState();
    }
}
