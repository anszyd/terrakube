package io.terrakube.api.plugin.elide;

import com.yahoo.elide.core.RequestScope;
import com.yahoo.elide.core.dictionary.EntityBinding;
import com.yahoo.elide.core.dictionary.EntityDictionary;
import com.yahoo.elide.core.dictionary.Injector;
import com.yahoo.elide.core.security.checks.Check;
import com.yahoo.elide.core.security.checks.UserCheck;
import com.yahoo.elide.core.security.obfuscation.IdObfuscator;
import com.yahoo.elide.core.type.ClassType;
import com.yahoo.elide.core.type.Type;
import com.yahoo.elide.core.utils.ClassScanner;
import com.yahoo.elide.core.utils.coerce.converters.Serde;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.workspace.Workspace;
import org.hibernate.Hibernate;
import org.hibernate.collection.spi.PersistentCollection;
import org.hibernate.proxy.HibernateProxy;
import org.hibernate.proxy.LazyInitializer;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * Custom Elide {@link EntityDictionary} solving two Hibernate/Elide integration hazards:
 *
 * <ol>
 *   <li><b>Lazy proxy IDs without initialization:</b> Elide's default {@code getId} / {@code getValue}
 *   reflectively read fields directly on field-access JPA entities, which returns {@code null} on
 *   uninitialized Hibernate ByteBuddy proxies (causing literal {@code "null"} IDs in GraphQL).
 *   This dictionary extracts JPA identifiers from {@link LazyInitializer#getIdentifier()} without
 *   initializing the proxy (falling back to the target for initialized proxies or {@code @EntityId}
 *   entities) and unproxies only when a non-ID field is read or written.</li>
 *   <li><b>No inverse {@code job} collection hydration on {@code POST /job}:</b> During Elide's
 *   pre-persist inverse-relation maintenance ({@code PersistentResource.addRelation} /
 *   {@code addInverseRelation}), copying/unioning {@code Organization.job} and {@code Workspace.job}
 *   would otherwise execute unbounded {@code SELECT ... FROM job} queries across all historical jobs.
 *   Because {@link Job#getId()} uses {@code GenerationType.IDENTITY}, checking
 *   {@code job.getId() == 0} on {@code scope.getNewPersistentResources()} activates strictly during
 *   pre-persist relation wiring (across JSON:API, {@code /operations}, and GraphQL) and turns off
 *   automatically once {@code em.persist} assigns an ID before response {@code ?include=} reads run.</li>
 * </ol>
 */
public class TerrakubeEntityDictionary extends EntityDictionary {

    public TerrakubeEntityDictionary(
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
    @SuppressWarnings({"unchecked", "rawtypes"})
    public String getId(Object value) {
        LazyInitializer initializer = extractInitializer(value);
        if (initializer == null) {
            return super.getId(value);
        }
        if (!initializer.isUninitialized()) {
            return super.getId(initializer.getImplementation());
        }
        Object identifier = initializer.getIdentifier();
        if (identifier == null) {
            return super.getId(initializer.getImplementation());
        }
        Type<?> entityType = ClassType.of(initializer.getPersistentClass());
        EntityBinding binding = getEntityBinding(entityType);
        if (binding != null && binding.getEntityIdField() != null) {
            return super.getId(initializer.getImplementation());
        }
        IdObfuscator obfuscator = getIdObfuscator();
        if (obfuscator != null) {
            return obfuscator.obfuscate(identifier);
        }
        Type<?> idType = getIdType(entityType);
        Class<?> lookupClass = idType != null && idType.getUnderlyingClass().isPresent()
                ? idType.getUnderlyingClass().get() : identifier.getClass();
        Serde serde = getSerdeLookup().apply(lookupClass);
        if (serde != null) {
            return String.valueOf(serde.serialize(identifier));
        }
        return String.valueOf(identifier);
    }

    @Override
    public Object getValue(Object entity, String fieldName, RequestScope scope) {
        LazyInitializer initializer = extractInitializer(entity);
        if (initializer != null) {
            String idFieldName = getIdFieldName(ClassType.of(initializer.getPersistentClass()));
            if (fieldName != null && fieldName.equals(idFieldName)) {
                Object identifier = initializer.getIdentifier();
                if (identifier != null) {
                    return identifier;
                }
            }
            entity = initializer.getImplementation();
        }
        Object value = super.getValue(entity, fieldName, scope);
        if (shouldAvoidHydratingJobCollection(entity, fieldName, value, scope)) {
            return new ArrayList<>();
        }
        return value;
    }

    @Override
    public void setValue(Object entity, String fieldName, Object value) {
        LazyInitializer initializer = extractInitializer(entity);
        if (initializer != null) {
            entity = initializer.getImplementation();
        }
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
        if (value == null || Hibernate.isInitialized(value)) {
            return false;
        }
        return scope != null
                && scope.getDeletedResources().isEmpty()
                && scope.getNewPersistentResources().stream()
                        .anyMatch(r -> r.getObject() instanceof Job job && job.getId() == 0);
    }

    private static LazyInitializer extractInitializer(Object value) {
        return value instanceof HibernateProxy proxy ? proxy.getHibernateLazyInitializer() : null;
    }
}
