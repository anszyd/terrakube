package io.terrakube.api.repository;

import io.terrakube.api.rs.project.access.ProjectAccess;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ProjectAccessRepository extends JpaRepository<ProjectAccess, UUID> {

    Optional<List<ProjectAccess>> findAllByProjectOrganizationIdAndNameIn(UUID projectOrganizationId, List<String> names);

    // Superset projection shared by WorkspaceReadFilter, JobReadFilter, HistoryReadFilter, and DexGroupServiceImpl.
    @Query("SELECT p.id AS projectId, o.id AS organizationId, pa.role AS role, pa.manageState AS manageState " +
            "FROM project_access pa " +
            "JOIN pa.project p " +
            "JOIN p.organization o " +
            "WHERE pa.name IN :names AND o.disabled = false")
    List<ProjectAccessGrant> findGrantsByNameIn(@Param("names") Collection<String> names);

    interface ProjectAccessGrant {
        UUID getProjectId();

        UUID getOrganizationId();

        String getRole();

        boolean isManageState();
    }
}
