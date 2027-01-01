package io.terrakube.api;

import com.github.tomakehurst.wiremock.client.WireMock;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.terrakube.api.repository.FederatedRepository;
import io.terrakube.api.rs.federated.Federated;
import io.terrakube.api.rs.federated.claim.FederatedClaim;
import io.terrakube.api.rs.job.Job;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockitoAnnotations;
import org.quartz.SchedulerException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.when;

/**
 * The federated provider lookup sits inside entity-level {@code @ReadPermission} checks, which Elide
 * evaluates once per record — and Elide materializes and permission-checks every member of a to-many
 * relationship just to emit its {@code {type, id}} linkage. Unmemoized, that made the query count
 * scale with total organization activity rather than with anything about the requested resource.
 *
 * <p>These tests pin four invariants:
 * <ol>
 *   <li>Built-in Terrakube PAT requests perform zero federated DB lookups.</li>
 *   <li>End-to-end federated OIDC requests share one request-scoped lookup across authentication
 *       and all Elide {@code @ReadPermission} checks.</li>
 *   <li>{@code findAllByIssuerUrlAndAudience} loads claims in a single joined SQL statement without
 *       N+1 selects, deduplicates root entities, and preserves zero-claim rows (LEFT JOIN).</li>
 *   <li>Elide JSON:API and GraphQL still serialize lazy {@code Federated.claims} cleanly.</li>
 * </ol>
 */
class FederatedLookupTests extends ServerApplicationTests {

    private static final String SIMPLE_ORGANIZATION = "d9b58bd3-f3fc-4056-a026-1163297e80a8";
    private static final String SIMPLE_WORKSPACE = "5ed411ca-7ab8-4d2f-b591-02d0d5788afc";

    @MockitoSpyBean
    FederatedRepository federatedRepository;

    @Autowired
    EntityManagerFactory entityManagerFactory;

    @Autowired
    PlatformTransactionManager transactionManager;

    @BeforeEach
    public void setup() throws SchedulerException {
        pauseScheduler();
        MockitoAnnotations.openMocks(this);
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
    }

    @AfterEach
    void tearDown() throws SchedulerException {
        resumeScheduler();
    }

    @Test
    void includingOrganizationDoesNotAddFederatedLookups() throws Exception {
        withFederatedAdminBearer(federatedJwt -> {
            long withoutInclude = countFederatedLookups(
                    "/api/v1/organization/" + SIMPLE_ORGANIZATION + "/workspace/" + SIMPLE_WORKSPACE,
                    federatedJwt);
            long withInclude = countFederatedLookups(
                    "/api/v1/organization/" + SIMPLE_ORGANIZATION + "/workspace/" + SIMPLE_WORKSPACE
                            + "?include=organization",
                    federatedJwt);

            assertEquals(1L, withoutInclude);
            assertEquals(withoutInclude, withInclude,
                    "attaching the organization must not re-run the federated lookup per related record");
        });
    }

    @Test
    void listingWorkspacesDoesNotAddFederatedLookupsPerRecord() throws Exception {
        withFederatedAdminBearer(federatedJwt -> {
            long singleWorkspace = countFederatedLookups(
                    "/api/v1/organization/" + SIMPLE_ORGANIZATION + "/workspace/" + SIMPLE_WORKSPACE,
                    federatedJwt);
            long allWorkspaces = countFederatedLookups(
                    "/api/v1/organization/" + SIMPLE_ORGANIZATION + "/workspace",
                    federatedJwt);

            assertEquals(1L, singleWorkspace);
            assertEquals(singleWorkspace, allWorkspaces,
                    "listing every workspace must cost the same federated lookups as fetching one");
        });
    }

    @Test
    void patRequestPerformsZeroFederatedLookups() {
        long lookups = countFederatedLookups(
                "/api/v1/organization/" + SIMPLE_ORGANIZATION + "/workspace/" + SIMPLE_WORKSPACE,
                generatePAT("TERRAKUBE_ADMIN"));

        assertEquals(0L, lookups,
                "built-in Terrakube PAT tokens must short-circuit before querying the federated table");
    }

    @Test
    void internalTokenRequestPerformsZeroFederatedLookups() {
        Job runningJob = newRunningJob(SIMPLE_ORGANIZATION, SIMPLE_WORKSPACE);
        try {
            long lookups = countFederatedLookups(
                    "/api/v1/organization/" + SIMPLE_ORGANIZATION + "/workspace/" + SIMPLE_WORKSPACE,
                    generateExecutorToken(runningJob.getId()));

            assertEquals(0L, lookups,
                    "built-in TerrakubeInternal tokens must short-circuit before querying the federated table");
        } finally {
            jobRepository.deleteById(runningJob.getId());
        }
    }

    @Test
    void federatedRequestSharesSingleLookupAcrossAuthenticationAndAuthorization() throws Exception {
        withFederatedAdminBearer(federatedJwt -> {
            long lookups = countFederatedLookups(
                    "/api/v1/organization/" + SIMPLE_ORGANIZATION + "/workspace?include=organization",
                    federatedJwt);
            assertEquals(1L, lookups,
                    "authentication filter and Elide authorization must share a single request-scoped federated lookup");
        });
    }

    @Test
    void findAllByIssuerUrlAndAudienceLoadsClaimsInSingleQueryWithoutNPlusOne() {
        String issuer = "https://oidc.example.test/" + UUID.randomUUID();
        String audience = "terrakube-test";
        UUID federatedId = seedFederatedWithClaims(
                "oidc-provider-" + UUID.randomUUID(), issuer, audience,
                Map.of("claim_0", "value_0", "claim_1", "value_1", "claim_2", "value_2"));
        UUID secondFederatedId = seedFederatedWithClaims(
                "oidc-provider-empty-" + UUID.randomUUID(), issuer, audience, Map.of());

        try {
            Statistics statistics = entityManagerFactory.unwrap(SessionFactory.class).getStatistics();
            statistics.setStatisticsEnabled(true);
            statistics.clear();
            List<Federated> found;
            long statements;
            long collectionFetches;
            try {
                // Executes outside any transaction (spring.jpa.open-in-view=false): claims must be
                // eagerly joined via @EntityGraph without triggering follow-up SELECTs or LazyInitializationException.
                found = federatedRepository.findAllByIssuerUrlAndAudience(issuer, audience);
                statements = statistics.getPrepareStatementCount();
                collectionFetches = statistics.getCollectionFetchCount();
            } finally {
                statistics.setStatisticsEnabled(false);
            }

            assertEquals(2, found.size(),
                    "LEFT JOIN must keep zero-claim credentials and deduplicate multi-claim root entities");
            Federated withClaims = found.stream()
                    .filter(f -> federatedId.equals(f.getId())).findFirst().orElseThrow();
            Federated withoutClaims = found.stream()
                    .filter(f -> secondFederatedId.equals(f.getId())).findFirst().orElseThrow();
            assertEquals(3, withClaims.getClaims().size(),
                    "claims must be loaded and accessible outside a transaction");
            assertTrue(withoutClaims.getClaims().isEmpty(),
                    "zero-claim credential must still be returned so auth fails closed");
            assertEquals(1L, statements,
                    "findAllByIssuerUrlAndAudience must load Federated rows and all claims in one SQL statement");
            assertEquals(0L, collectionFetches,
                    "findAllByIssuerUrlAndAudience must not trigger secondary federated_claim collection fetches");

            // Verify Elide JSON:API and GraphQL still serialize lazy claims when requested.
            String pat = generatePAT("TERRAKUBE_ADMIN");
            given()
                    .headers("Authorization", "Bearer " + pat)
                    .when()
                    .get("/api/v1/federated/" + federatedId + "?include=claims")
                    .then()
                    .statusCode(HttpStatus.OK.value())
                    .body("included", hasSize(3));

            String graphQlQuery = String.format(
                    "{\"query\":\"{ federated(ids: [\\\"%s\\\"]) { edges { node { id name claims { edges { node { id claimKey claimValue } } } } } } }\"}",
                    federatedId);
            given()
                    .headers("Authorization", "Bearer " + pat, "Content-Type", "application/json")
                    .body(graphQlQuery)
                    .when()
                    .post("/graphql/api/v1")
                    .then()
                    .statusCode(HttpStatus.OK.value())
                    .body("data.federated.edges[0].node.id", equalTo(federatedId.toString()))
                    .body("data.federated.edges[0].node.claims.edges", hasSize(3));
        } finally {
            deleteFederatedWithClaims(federatedId);
            deleteFederatedWithClaims(secondFederatedId);
        }
    }

    private UUID seedFederatedWithClaims(String name, String issuer, String audience, Map<String, String> claims) {
        return new TransactionTemplate(transactionManager).execute(status -> {
            EntityManager em = entityManagerFactory.createEntityManager();
            try {
                em.joinTransaction();
                Federated federated = new Federated();
                federated.setName(name);
                federated.setIssuerUrl(issuer);
                federated.setAudience(audience);
                em.persist(federated);
                for (Map.Entry<String, String> entry : claims.entrySet()) {
                    FederatedClaim claim = new FederatedClaim();
                    claim.setClaimKey(entry.getKey());
                    claim.setClaimValue(entry.getValue());
                    claim.setFederated(federated);
                    em.persist(claim);
                }
                em.flush();
                return federated.getId();
            } finally {
                em.close();
            }
        });
    }

    private void deleteFederatedWithClaims(UUID federatedId) {
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            EntityManager em = entityManagerFactory.createEntityManager();
            try {
                em.joinTransaction();
                em.createQuery("DELETE FROM federated_claim c WHERE c.federated.id = :id")
                        .setParameter("id", federatedId)
                        .executeUpdate();
                em.createQuery("DELETE FROM federated f WHERE f.id = :id")
                        .setParameter("id", federatedId)
                        .executeUpdate();
            } finally {
                em.close();
            }
        });
    }

    @FunctionalInterface
    private interface ThrowingConsumer<T> {
        void accept(T value) throws Exception;
    }

    private void withFederatedAdminBearer(ThrowingConsumer<String> consumer) throws Exception {
        RSAKey rsaKey = new RSAKeyGenerator(2048).keyID("federated-test-key-" + UUID.randomUUID()).generate();
        String issuer = "http://localhost:" + wireMockServer.port() + "/oidc-" + UUID.randomUUID();
        String audience = "terrakube-federated-e2e";
        String issuerPath = issuer.substring(("http://localhost:" + wireMockServer.port()).length());

        wireMockServer.stubFor(WireMock.get(WireMock.urlEqualTo(issuerPath + "/.well-known/openid-configuration"))
                .willReturn(WireMock.aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"issuer\":\"" + issuer + "\",\"jwks_uri\":\"" + issuer + "/jwks\"}")));
        wireMockServer.stubFor(WireMock.get(WireMock.urlEqualTo(issuerPath + "/jwks"))
                .willReturn(WireMock.aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody(new JWKSet(rsaKey.toPublicJWK()).toString())));

        UUID federatedId = seedFederatedWithClaims(
                "TERRAKUBE_ADMIN", issuer, audience,
                Map.of("repository", "acme/infra", "environment", "staging"));
        try {
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey.getKeyID()).build(),
                    new JWTClaimsSet.Builder()
                            .issuer(issuer)
                            .subject("repo:acme/infra:environment:staging")
                            .audience(audience)
                            .claim("repository", "acme/infra")
                            .claim("environment", "staging")
                            .issueTime(Date.from(Instant.now().minusSeconds(10)))
                            .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                            .build());
            jwt.sign(new RSASSASigner(rsaKey));
            consumer.accept(jwt.serialize());
        } finally {
            deleteFederatedWithClaims(federatedId);
        }
    }

    private long countFederatedLookups(String path, String bearerToken) {
        clearInvocations(federatedRepository);

        given()
                .headers("Authorization", "Bearer " + bearerToken)
                .when()
                .get(path)
                .then()
                .statusCode(HttpStatus.OK.value());

        return mockingDetails(federatedRepository).getInvocations().stream()
                .filter(invocation -> "findAllByIssuerUrlAndAudience".equals(invocation.getMethod().getName()))
                .count();
    }
}
