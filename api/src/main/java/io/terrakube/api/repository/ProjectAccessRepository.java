package io.terrakube.api.repository;

import io.terrakube.api.rs.project.access.ProjectAccess;
import jakarta.persistence.QueryHint;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ProjectAccessRepository extends JpaRepository<ProjectAccess, UUID> {

    Optional<List<ProjectAccess>> findAllByProjectOrganizationIdAndNameIn(UUID projectOrganizationId, List<String> names);

    // Pre-resolution projection for WorkspaceReadFilter: flushMode=COMMIT prevents auto-flushing unrelated dirty entities.
    @QueryHints(@QueryHint(name = "org.hibernate.flushMode", value = "COMMIT"))
    @Query("SELECT DISTINCT p.id AS projectId, o.id AS organizationId " +
            "FROM project_access pa " +
            "JOIN pa.project p " +
            "JOIN p.organization o " +
            "WHERE pa.name IN :names AND o.disabled = false")
    List<ProjectAccessScope> findAccessibleProjectsByNameIn(@Param("names") Collection<String> names);

    interface ProjectAccessScope {
        UUID getProjectId();

        UUID getOrganizationId();
    }

}
