package io.terrakube.api.plugin.elide;

import com.yahoo.elide.core.PersistentResource;
import com.yahoo.elide.core.RequestScope;
import com.yahoo.elide.core.datastore.DataStore;
import com.yahoo.elide.core.datastore.DataStoreIterableBuilder;
import com.yahoo.elide.core.datastore.DataStoreTransaction;
import com.yahoo.elide.core.dictionary.EntityDictionary;
import com.yahoo.elide.core.dictionary.Injector;
import com.yahoo.elide.core.lifecycle.LifeCycleHook;
import com.yahoo.elide.core.request.EntityProjection;
import com.yahoo.elide.core.request.Relationship;
import com.yahoo.elide.jsonapi.JsonApiRequestScope;
import com.yahoo.elide.jsonapi.models.Data;
import com.yahoo.elide.jsonapi.models.JsonApiDocument;
import com.yahoo.elide.jsonapi.models.Resource;
import io.terrakube.api.rs.Organization;
import io.terrakube.api.rs.checks.project.PolicyProjectAccess;
import io.terrakube.api.rs.job.Job;
import io.terrakube.api.rs.workspace.Workspace;
import org.hibernate.collection.spi.PersistentCollection;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class JobCreateAwareEntityDictionaryTest {

    private JobCreateAwareEntityDictionary dictionary;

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
        dictionary = new JobCreateAwareEntityDictionary(
                base.getCheckMappings(),
                base.getRoleChecks(),
                base.getInjector(),
                base.getSerdeLookup(),
                base.getEntitiesToExclude(),
                base.getScanner(),
                base.getIdObfuscator());
        dictionary.bindEntity(Organization.class);
        dictionary.bindEntity(Workspace.class);
        dictionary.bindEntity(Job.class);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private List<Job> uninitializedCollection() {
        interface PersistentJobList extends List<Job>, PersistentCollection<Job> {
        }
        PersistentJobList list = mock(PersistentJobList.class);
        when(list.wasInitialized()).thenReturn(false);
        return list;
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private JsonApiRequestScope jobCreateScope(String resourceType, boolean withNewJob, boolean withDeleted) {
        JsonApiRequestScope scope = mock(JsonApiRequestScope.class);
        JsonApiDocument document = new JsonApiDocument();
        Resource resource = new Resource(resourceType, "1");
        document.setData(new Data<>(resource));
        when(scope.getJsonApiDocument()).thenReturn(document);

        Set<PersistentResource> newResources = new LinkedHashSet<>();
        if (withNewJob) {
            PersistentResource<Job> pr = mock(PersistentResource.class);
            when(pr.getObject()).thenReturn(new Job());
            newResources.add(pr);
        }
        when(scope.getNewPersistentResources()).thenReturn(newResources);

        LinkedHashSet<PersistentResource> deletedResources = new LinkedHashSet<>();
        if (withDeleted) {
            deletedResources.add(mock(PersistentResource.class));
        }
        when(scope.getDeletedResources()).thenReturn(deletedResources);
        return scope;
    }

    @Test
    void returnsFreshEmptyListForUninitializedOrganizationJobDuringJobCreate() {
        Organization org = new Organization();
        List<Job> uninitialized = uninitializedCollection();
        org.setJob(uninitialized);

        Object result = dictionary.getValue(org, "job", jobCreateScope("job", true, false));

        assertThat(result).isNotSameAs(uninitialized).isInstanceOf(List.class);
        assertThat((List<?>) result).isEmpty();
        assertThat(org.getJob()).isSameAs(uninitialized);
    }

    @Test
    void returnsFreshEmptyListForUninitializedWorkspaceJobDuringJobCreate() {
        Workspace workspace = new Workspace();
        List<Job> uninitialized = uninitializedCollection();
        workspace.setJob(uninitialized);

        Object result = dictionary.getValue(workspace, "job", jobCreateScope("job", true, false));

        assertThat(result).isNotSameAs(uninitialized).isInstanceOf(List.class);
        assertThat((List<?>) result).isEmpty();
        assertThat(workspace.getJob()).isSameAs(uninitialized);
    }

    @Test
    void preservesRealCollectionWhenAlreadyInitialized() {
        Organization org = new Organization();
        List<Job> initialized = List.of(new Job());
        org.setJob(initialized);

        Object result = dictionary.getValue(org, "job", jobCreateScope("job", true, false));

        assertThat(result).isSameAs(initialized);
    }

    @Test
    void preservesRealCollectionWhenNoNewJobOrNonJobDocumentOrDeletionPresent() {
        Organization org = new Organization();
        List<Job> uninitialized = uninitializedCollection();
        org.setJob(uninitialized);

        assertThat(dictionary.getValue(org, "job", jobCreateScope("job", false, false))).isSameAs(uninitialized);
        assertThat(dictionary.getValue(org, "job", jobCreateScope("workspace", true, false))).isSameAs(uninitialized);
        assertThat(dictionary.getValue(org, "job", jobCreateScope("job", true, true))).isSameAs(uninitialized);
        assertThat(dictionary.getValue(org, "job", mock(RequestScope.class))).isSameAs(uninitialized);
        assertThat(dictionary.getValue(org, "job", null)).isSameAs(uninitialized);
    }

    @Test
    void preservesRealCollectionDuringToManyRelationRead() {
        Organization org = new Organization();
        List<Job> uninitialized = uninitializedCollection();
        org.setJob(uninitialized);
        JsonApiRequestScope scope = jobCreateScope("job", true, false);
        when(scope.getDictionary()).thenReturn(dictionary);

        DataStore delegateStore = mock(DataStore.class);
        DataStoreTransaction delegateTx = mock(DataStoreTransaction.class);
        when(delegateStore.beginReadTransaction()).thenReturn(delegateTx);

        AtomicReference<Object> seenInsideRead = new AtomicReference<>();
        when(delegateTx.getToManyRelation(any(), any(), any(), any())).thenAnswer(inv -> {
            seenInsideRead.set(dictionary.getValue(org, "job", scope));
            return new DataStoreIterableBuilder<>(List.of()).build();
        });

        ProtectedFieldGuardDataStore store = new ProtectedFieldGuardDataStore(
                delegateStore, mock(PolicyProjectAccess.class));
        DataStoreTransaction tx = store.beginReadTransaction();
        Relationship relationship = Relationship.builder()
                .name("job")
                .alias("job")
                .projection(EntityProjection.builder().type(Job.class).build())
                .build();

        tx.getToManyRelation(tx, org, relationship, scope);

        assertThat(seenInsideRead.get()).isSameAs(uninitialized);
        assertThat(ProtectedFieldGuardDataStore.isInToManyRead()).isFalse();
    }

    @Test
    @SuppressWarnings("unchecked")
    void setValueDoesNotOverwriteUninitializedJobPersistentCollection() {
        Organization org = new Organization();
        List<Job> orgUninitialized = uninitializedCollection();
        org.setJob(orgUninitialized);

        Workspace ws = new Workspace();
        List<Job> wsUninitialized = uninitializedCollection();
        ws.setJob(wsUninitialized);

        JsonApiRequestScope scope = jobCreateScope("job", true, false);
        List<Job> orgScratch = (List<Job>) dictionary.getValue(org, "job", scope);
        orgScratch.add(new Job());
        dictionary.setValue(org, "job", orgScratch);

        List<Job> wsScratch = (List<Job>) dictionary.getValue(ws, "job", scope);
        wsScratch.add(new Job());
        dictionary.setValue(ws, "job", wsScratch);

        assertThat(org.getJob()).isSameAs(orgUninitialized);
        assertThat(ws.getJob()).isSameAs(wsUninitialized);

        List<Job> initializedReplacement = List.of(new Job());
        org.setJob(List.of());
        dictionary.setValue(org, "job", initializedReplacement);
        assertThat(org.getJob()).isSameAs(initializedReplacement);
    }
}
