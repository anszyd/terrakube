package io.terrakube.api.plugin.elide;

import com.yahoo.elide.core.dictionary.EntityDictionary;
import com.yahoo.elide.core.dictionary.Injector;
import com.yahoo.elide.core.lifecycle.LifeCycleHook;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.agent.Agent;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.job.step.Step;
import io.terrakube.api.rs.project.Project;
import io.terrakube.api.rs.workspace.Workspace;
import org.hibernate.proxy.HibernateProxy;
import org.hibernate.proxy.LazyInitializer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class HibernateProxyAwareEntityDictionaryTest {

    private HibernateProxyAwareEntityDictionary dictionary;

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
        dictionary = new HibernateProxyAwareEntityDictionary(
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
    }

    @Test
    void getIdExtractsIdentifierFromUninitializedHibernateProxyWithoutInitializingIt() {
        UUID projectId = UUID.randomUUID();
        LazyInitializer initializer = mock(LazyInitializer.class);
        when(initializer.getIdentifier()).thenReturn(projectId);
        doReturn(Project.class).when(initializer).getPersistentClass();
        HibernateProxy proxy = mock(HibernateProxy.class);
        when(proxy.getHibernateLazyInitializer()).thenReturn(initializer);

        String resolved = dictionary.getId(proxy);

        assertThat(resolved).isEqualTo(projectId.toString());
        verify(initializer, never()).getImplementation();
    }

    @Test
    void getValueForIdFieldReturnsIdentifierWithoutInitializingProxy() {
        UUID agentId = UUID.randomUUID();
        LazyInitializer initializer = mock(LazyInitializer.class);
        when(initializer.getIdentifier()).thenReturn(agentId);
        doReturn(Agent.class).when(initializer).getPersistentClass();
        HibernateProxy proxy = mock(HibernateProxy.class);
        when(proxy.getHibernateLazyInitializer()).thenReturn(initializer);

        Object resolved = dictionary.getValue(proxy, "id", null);

        assertThat(resolved).isEqualTo(agentId);
        verify(initializer, never()).getImplementation();
    }

    @Test
    void getValueForNonIdFieldUnproxiesAndReadsUnderlyingTargetField() {
        Project realProject = new Project();
        realProject.setId(UUID.randomUUID());
        realProject.setName("platform-core");

        LazyInitializer initializer = mock(LazyInitializer.class);
        when(initializer.getIdentifier()).thenReturn(realProject.getId());
        doReturn(Project.class).when(initializer).getPersistentClass();
        when(initializer.getImplementation()).thenReturn(realProject);
        HibernateProxy proxy = mock(HibernateProxy.class);
        when(proxy.getHibernateLazyInitializer()).thenReturn(initializer);

        Object resolvedName = dictionary.getValue(proxy, "name", null);

        assertThat(resolvedName).isEqualTo("platform-core");
        verify(initializer).getImplementation();
    }

    @Test
    void setValueUnproxiesAndUpdatesUnderlyingTarget() {
        Project realProject = new Project();
        realProject.setId(UUID.randomUUID());
        realProject.setName("before");

        LazyInitializer initializer = mock(LazyInitializer.class);
        when(initializer.getIdentifier()).thenReturn(realProject.getId());
        doReturn(Project.class).when(initializer).getPersistentClass();
        when(initializer.getImplementation()).thenReturn(realProject);
        HibernateProxy proxy = mock(HibernateProxy.class);
        when(proxy.getHibernateLazyInitializer()).thenReturn(initializer);

        dictionary.setValue(proxy, "name", "after");

        assertThat(realProject.getName()).isEqualTo("after");
    }

    @Test
    void plainEntitiesContinueToDelegateNormally() {
        Project project = new Project();
        UUID id = UUID.randomUUID();
        project.setId(id);
        project.setName("direct");

        assertThat(dictionary.getId(project)).isEqualTo(id.toString());
        assertThat(dictionary.getValue(project, "name", null)).isEqualTo("direct");
    }

    @Test
    void getIdAndGetValueHandlePrimitiveIntJobProxyWithoutInitializing() {
        LazyInitializer initializer = mock(LazyInitializer.class);
        when(initializer.getIdentifier()).thenReturn(42);
        doReturn(Job.class).when(initializer).getPersistentClass();
        HibernateProxy proxy = mock(HibernateProxy.class);
        when(proxy.getHibernateLazyInitializer()).thenReturn(initializer);

        assertThat(dictionary.getId(proxy)).isEqualTo("42");
        assertThat(dictionary.getValue(proxy, "id", null)).isEqualTo(42);
        verify(initializer, never()).getImplementation();
    }
}
