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
import org.hibernate.proxy.HibernateProxy;
import org.hibernate.proxy.LazyInitializer;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * {@link EntityDictionary} that handles Hibernate lazy proxies safely for field-access JPA entities.
 *
 * <p>Elide's default {@link EntityDictionary#getId(Object)} and {@link EntityDictionary#getValue}
 * reflectively read {@code java.lang.reflect.Field} directly on the entity instance when entities use
 * JPA field access. On an uninitialized Hibernate ByteBuddy proxy, the proxy subclass's backing
 * fields are unset ({@code null}/{@code 0}/{@code false}), which caused {@code getId(proxy)} to
 * serialize the literal string {@code "null"} (most visibly in GraphQL nested relationships) and
 * {@code getValue(proxy, field, scope)} to read empty attribute values.
 *
 * <p>This dictionary extracts identifiers directly from {@link LazyInitializer#getIdentifier()}
 * without initializing the proxy, and unproxies the target via {@link LazyInitializer#getImplementation()}
 * only when a non-ID field is actually read or written.
 */
public class HibernateProxyAwareEntityDictionary extends EntityDictionary {

    public HibernateProxyAwareEntityDictionary(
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
        Object identifier = initializer.getIdentifier();
        if (identifier == null) {
            return super.getId(initializer.getImplementation());
        }
        Type<?> entityType = ClassType.of(initializer.getPersistentClass());
        boolean isEntityId = hasEntityIdField(entityType);
        IdObfuscator obfuscator = getIdObfuscator();
        if (!isEntityId && obfuscator != null) {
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
        return super.getValue(entity, fieldName, scope);
    }

    @Override
    public void setValue(Object entity, String fieldName, Object value) {
        LazyInitializer initializer = extractInitializer(entity);
        if (initializer != null) {
            entity = initializer.getImplementation();
        }
        super.setValue(entity, fieldName, value);
    }

    private static LazyInitializer extractInitializer(Object value) {
        return value instanceof HibernateProxy proxy ? proxy.getHibernateLazyInitializer() : null;
    }

    private boolean hasEntityIdField(Type<?> type) {
        Type<?> cursor = type;
        while (cursor != null) {
            try {
                EntityBinding binding = getEntityBinding(cursor);
                if (binding.getEntityIdField() != null) {
                    return true;
                }
                if (binding.getIdField() != null) {
                    return false;
                }
            } catch (RuntimeException ignored) {
                // Walk up superclass hierarchy just like EntityDictionary.getId.
            }
            cursor = cursor.getSuperclass();
        }
        return false;
    }
}
