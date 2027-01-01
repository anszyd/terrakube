package io.terrakube.api.plugin.elide;

import com.yahoo.elide.core.RequestScope;
import com.yahoo.elide.core.dictionary.EntityDictionary;
import com.yahoo.elide.core.dictionary.Injector;
import com.yahoo.elide.core.security.checks.Check;
import com.yahoo.elide.core.security.checks.UserCheck;
import com.yahoo.elide.core.security.obfuscation.IdObfuscator;
import com.yahoo.elide.core.type.Type;
import com.yahoo.elide.core.utils.ClassScanner;
import com.yahoo.elide.core.utils.coerce.converters.Serde;
import com.yahoo.elide.jsonapi.JsonApiRequestScope;
import com.yahoo.elide.jsonapi.models.JsonApiDocument;
import com.yahoo.elide.jsonapi.models.Resource;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.workspace.Workspace;
import org.hibernate.Hibernate;
import org.hibernate.collection.spi.PersistentCollection;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * Prevents Elide's inverse-collection maintenance from hydrating every historical {@link Job}
 * in an {@link Organization} or {@link Workspace} when a new job is created.
 *
 * <p>On {@code POST /api/v1/organization/{id}/job}, Elide's {@code PersistentResource.addRelation}
 * and {@code addInverseRelation} copy and union the parent's {@code @OneToMany(mappedBy = ...)}
 * collection in memory before setting the owning {@code Job.organization} / {@code Job.workspace}
 * foreign keys. Iterating an uninitialized Hibernate {@code PersistentBag} executes an unbounded
 * {@code SELECT ... FROM job WHERE organization_id = ?} (and {@code WHERE workspace_id = ?}) across
 * the entire lifetime history of the org/workspace.
 *
 * <p>When a request is creating a {@link Job} and the parent's inverse {@code job} collection has
 * not been initialized, returning a fresh empty list for the write-side collection update lets
 * Elide evaluate {@code @UpdatePermission} and set the owning foreign keys without touching or
 * overwriting Hibernate's managed {@code PersistentBag}. All read traversals
 * ({@code getToManyRelation}), updates, and deletes continue to see the real JPA collection.
 */
public class JobCreateAwareEntityDictionary extends EntityDictionary {

    public JobCreateAwareEntityDictionary(
            Map<String, Class<? extends Check>> checks,
            Map<String, UserCheck> roleChecks,
            Injector injector,
            Function<Class, Serde> serdeLookup,
            Set<Type<?>> entitiesToExclude,
            ClassScanner scanner,
            IdObfuscator idObfuscator) {
        super(new HashMap<>(checks), roleChecks, injector, serdeLookup, entitiesToExclude, scanner, idObfuscator);
    }

    @Override
    public Object getValue(Object entity, String fieldName, RequestScope scope) {
        Object value = super.getValue(entity, fieldName, scope);
        if (shouldAvoidHydratingJobCollection(entity, fieldName, value, scope)) {
            return new ArrayList<>();
        }
        return value;
    }

    @Override
    public void setValue(Object entity, String fieldName, Object value) {
        if ("job".equals(fieldName) && !(value instanceof PersistentCollection<?>)) {
            Object current = entity instanceof Organization org ? org.getJob()
                    : entity instanceof Workspace ws ? ws.getJob() : null;
            if (current != null && !Hibernate.isInitialized(current)) {
                return;
            }
        }
        super.setValue(entity, fieldName, value);
    }

    private static boolean shouldAvoidHydratingJobCollection(
            Object entity, String fieldName, Object value, RequestScope scope) {
        if (!"job".equals(fieldName)) {
            return false;
        }
        if (!(entity instanceof Organization) && !(entity instanceof Workspace)) {
            return false;
        }
        if (ProtectedFieldGuardDataStore.isInToManyRead()) {
            return false;
        }
        if (value == null || Hibernate.isInitialized(value)) {
            return false;
        }
        return scope != null && isCreatingJobRequest(scope);
    }

    private static boolean isCreatingJobRequest(RequestScope scope) {
        if (!(scope instanceof JsonApiRequestScope jsonApiScope)) {
            return false;
        }
        if (!scope.getDeletedResources().isEmpty()) {
            return false;
        }
        JsonApiDocument document = jsonApiScope.getJsonApiDocument();
        if (document == null || document.getData() == null || !document.getData().isToOne()) {
            return false;
        }
        Resource resource = document.getData().getSingleValue();
        if (resource == null || !"job".equals(resource.getType())) {
            return false;
        }
        return scope.getNewPersistentResources().stream()
                .anyMatch(newResource -> newResource.getObject() instanceof Job);
    }
}
