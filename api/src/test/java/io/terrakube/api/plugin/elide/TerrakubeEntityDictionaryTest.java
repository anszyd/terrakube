package io.terrakube.api.plugin.elide;

import com.yahoo.elide.annotation.EntityId;
import com.yahoo.elide.annotation.Include;
import com.yahoo.elide.core.PersistentResource;
import com.yahoo.elide.core.RequestScope;
import com.yahoo.elide.core.dictionary.EntityDictionary;
import com.yahoo.elide.core.dictionary.Injector;
import com.yahoo.elide.core.lifecycle.LifeCycleHook;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.agent.Agent;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.job.step.Step;
import io.terrakube.api.rs.project.Project;
import io.terrakube.api.rs.workspace.Workspace;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import org.hibernate.collection.spi.PersistentBag;
import org.hibernate.proxy.HibernateProxy;
import org.hibernate.proxy.LazyInitializer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TerrakubeEntityDictionaryTest {

    private TerrakubeEntityDictionary dictionary;

    @Include
    @Entity(name = "entity_id_sample")
    static class EntityIdSample {
        @Id
        private UUID dbId;

        @EntityId
        private String externalKey;
    }

    @BeforeEach
    void setUp() {
        Injector stubInjector = new Injector() {
            @Override
            public void inject(Object entity) {
            }

            @Override
            public <T> T instantiate(Class<T> cls) {
                if (LifeCycleHook.class.isAssignableFrom(cls)) {
                    return mock(cls);
                }
                return EntityDictionary.DEFAULT_INJECTOR.instantiate(cls);
            }
        };
        EntityDictionary base = EntityDictionary.builder().injector(stubInjector).build();
        dictionary = new TerrakubeEntityDictionary(
                base.getCheckMappings(),
                base.getRoleChecks(),
                base.getInjector(),
                base.getSerdeLookup(),
                base.getEntitiesToExclude(),
                base.getScanner(),
                base.getIdObfuscator());
        dictionary.bindEntity(Organization.class);
        dictionary.bindEntity(Project.class);
        dictionary.bindEntity(Workspace.class);
        dictionary.bindEntity(Agent.class);
        dictionary.bindEntity(Job.class);
        dictionary.bindEntity(Step.class);
        dictionary.bindEntity(EntityIdSample.class);
    }

    @Test
    void getIdExtractsIdentifierFromUninitializedHibernateProxyWithoutInitializingIt() {
        UUID projectId = UUID.randomUUID();
        LazyInitializer initializer = uninitializedProxyInitializer(Project.class, projectId);
        HibernateProxy proxy = proxyFor(initializer);

        assertThat(dictionary.getId(proxy)).isEqualTo(projectId.toString());
        verify(initializer, never()).getImplementation();
    }

    @Test
    void getIdDelegatesInitializedProxyAndEntityIdEntitiesToTarget() {
        Project realProject = new Project();
        realProject.setId(UUID.randomUUID());
        LazyInitializer initialized = mock(LazyInitializer.class);
        when(initialized.isUninitialized()).thenReturn(false);
        when(initialized.getImplementation()).thenReturn(realProject);
        assertThat(dictionary.getId(proxyFor(initialized))).isEqualTo(realProject.getId().toString());
        verify(initialized).getImplementation();

        EntityIdSample sample = new EntityIdSample();
        sample.dbId = UUID.randomUUID();
        sample.externalKey = "ext-key-123";
        LazyInitializer entityIdInit = uninitializedProxyInitializer(EntityIdSample.class, sample.dbId);
        when(entityIdInit.getImplementation()).thenReturn(sample);
        assertThat(dictionary.getId(proxyFor(entityIdInit))).isEqualTo("ext-key-123");
        verify(entityIdInit).getImplementation();
    }

    @Test
    void getValueReadsIdWithoutInitializingAndUnproxiesNonIdFields() {
        UUID agentId = UUID.randomUUID();
        LazyInitializer agentInit = uninitializedProxyInitializer(Agent.class, agentId);
        assertThat(dictionary.getValue(proxyFor(agentInit), "id", null)).isEqualTo(agentId);
        verify(agentInit, never()).getImplementation();

        Project realProject = new Project();
        realProject.setId(UUID.randomUUID());
        realProject.setName("platform-core");
        LazyInitializer projectInit = uninitializedProxyInitializer(Project.class, realProject.getId());
        when(projectInit.getImplementation()).thenReturn(realProject);
        HibernateProxy proxy = proxyFor(projectInit);

        assertThat(dictionary.getValue(proxy, "name", null)).isEqualTo("platform-core");
        dictionary.setValue(proxy, "name", "updated");
        assertThat(realProject.getName()).isEqualTo("updated");
    }

    @Test
    void getIdAndGetValueHandlePrimitiveIntJobProxyWithoutInitializing() {
        LazyInitializer initializer = uninitializedProxyInitializer(Job.class, 42);
        HibernateProxy proxy = proxyFor(initializer);

        assertThat(dictionary.getId(proxy)).isEqualTo("42");
        assertThat(dictionary.getValue(proxy, "id", null)).isEqualTo(42);
        verify(initializer, never()).getImplementation();
    }

    @Test
    void getValueSkipsUninitializedJobCollectionOnlyWhileNewJobIsUnpersisted() {
        Organization org = new Organization();
        Workspace ws = new Workspace();
        PersistentBag<Job> orgBag = uninitializedBag();
        PersistentBag<Job> wsBag = uninitializedBag();
        org.setJob(orgBag);
        ws.setJob(wsBag);

        Job unpersistedJob = new Job();
        RequestScope prePersistScope = scopeWithNewJob(unpersistedJob);
        assertThat(dictionary.getValue(org, "job", prePersistScope)).isInstanceOf(ArrayList.class).asList().isEmpty();
        assertThat(dictionary.getValue(ws, "job", prePersistScope)).isInstanceOf(ArrayList.class).asList().isEmpty();

        // Once em.persist assigns an ID (> 0), response serialization sees the real PersistentBag.
        unpersistedJob.setId(101);
        RequestScope postPersistScope = scopeWithNewJob(unpersistedJob);
        assertThat(dictionary.getValue(org, "job", postPersistScope)).isSameAs(orgBag);
        assertThat(dictionary.getValue(ws, "job", postPersistScope)).isSameAs(wsBag);

        // setValue must never overwrite an uninitialized PersistentBag with a plain ArrayList.
        dictionary.setValue(org, "job", new ArrayList<>());
        dictionary.setValue(ws, "job", new ArrayList<>());
        assertThat(org.getJob()).isSameAs(orgBag);
        assertThat(ws.getJob()).isSameAs(wsBag);
    }

    @SuppressWarnings("unchecked")
    private static PersistentBag<Job> uninitializedBag() {
        PersistentBag<Job> bag = mock(PersistentBag.class);
        when(bag.wasInitialized()).thenReturn(false);
        return bag;
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static RequestScope scopeWithNewJob(Job job) {
        RequestScope scope = mock(RequestScope.class);
        PersistentResource<Job> resource = mock(PersistentResource.class);
        when(resource.getObject()).thenReturn(job);
        when(scope.getDeletedResources()).thenReturn(new java.util.LinkedHashSet<>());
        when(scope.getNewPersistentResources()).thenReturn((Set) Set.of(resource));
        return scope;
    }

    private static LazyInitializer uninitializedProxyInitializer(Class<?> persistentClass, Object id) {
        LazyInitializer initializer = mock(LazyInitializer.class);
        when(initializer.isUninitialized()).thenReturn(true);
        when(initializer.getIdentifier()).thenReturn(id);
        doReturn(persistentClass).when(initializer).getPersistentClass();
        return initializer;
    }

    private static HibernateProxy proxyFor(LazyInitializer initializer) {
        HibernateProxy proxy = mock(HibernateProxy.class);
        when(proxy.getHibernateLazyInitializer()).thenReturn(initializer);
        return proxy;
    }
}
