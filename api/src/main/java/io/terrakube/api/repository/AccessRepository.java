package io.terrakube.api.repository;

import jakarta.persistence.QueryHint;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.repository.query.Param;
import io.terrakube.api.rs.workspace.access.Access;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AccessRepository extends JpaRepository<Access, UUID> {

    Optional<List<Access>> findAllByWorkspaceOrganizationIdAndNameIn(UUID workspaceOrganizationId, List<String> names);

    // Pre-resolution projection for WorkspaceReadFilter: LEFT JOIN project so unassigned workspaces are retained.
    @QueryHints(@QueryHint(name = "org.hibernate.flushMode", value = "COMMIT"))
    @Query("SELECT DISTINCT w.id AS workspaceId, o.id AS organizationId, p.id AS projectId " +
            "FROM access a " +
            "JOIN a.workspace w " +
            "JOIN w.organization o " +
            "LEFT JOIN w.project p " +
            "WHERE a.name IN :names AND w.deleted = false AND o.disabled = false")
    List<WorkspaceAccessScope> findAccessibleWorkspacesByNameIn(@Param("names") Collection<String> names);

    interface WorkspaceAccessScope {
        UUID getWorkspaceId();

        UUID getOrganizationId();

        UUID getProjectId();
    }

}
