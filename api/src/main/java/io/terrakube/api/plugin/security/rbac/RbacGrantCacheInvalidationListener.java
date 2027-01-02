package io.terrakube.api.plugin.security.rbac;

import jakarta.persistence.PostPersist;
import jakarta.persistence.PostRemove;
import jakarta.persistence.PostUpdate;

/**
 * Evicts the current HTTP request's memoized RBAC grant snapshot whenever a {@code Team},
 * {@code ProjectAccess}, or {@code Access} row is created, modified, or deleted so subsequent
 * checks in atomic/multi-operation requests immediately see the updated permissions.
 */
public class RbacGrantCacheInvalidationListener {

    @PostPersist
    @PostUpdate
    @PostRemove
    public void onGrantMutated(Object ignored) {
        RequestWorkspaceAccessResolver.invalidateCurrentRequest();
    }
}
