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
import jakarta.persistence.Persistence;
import org.hibernate.SessionFactory;
import org.hibernate.stat.CollectionStatistics;
import org.hibernate.stat.Statistics;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockitoAnnotations;
import org.quartz.SchedulerException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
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
 * Verifies end-to-end federated lookup scoping and eager claim loading:
 * <ul>
 *   <li>Federated OIDC requests share one request-scoped lookup across authentication and Elide
 *       authorization, flat across {@code ?include=organization} and workspace listing.</li>
 *   <li>Built-in Terrakube PAT and {@code TerrakubeInternal} tokens perform zero federated lookups.</li>
 *   <li>{@code findAllByIssuerUrlAndAudience} eagerly loads {@code claims} via {@code @EntityGraph}
 *       without secondary collection fetches, while Elide JSON:API and GraphQL still serialize lazy claims.</li>
 * </ul>
 */
class FederatedLookupTests extends ServerApplicationTests {

    private static final String SIMPLE_ORGANIZATION = "d9b58bd3-f3fc-4056-a026-1163297e80a8";
    private static final String SIMPLE_WORKSPACE = "5ed411ca-7ab8-4d2f-b591-02d0d5788afc";
    private static final String WORKSPACE_PATH =
            "/api/v1/organization/" + SIMPLE_ORGANIZATION + "/workspace/" + SIMPLE_WORKSPACE;
    private static final String WORKSPACES_PATH = "/api/v1/organization/" + SIMPLE_ORGANIZATION + "/workspace";

    private static RSAKey rsaKey;

    @MockitoSpyBean
    FederatedRepository federatedRepository;

    @Autowired
    EntityManager entityManager;

    @Autowired
    TransactionTemplate transactions;

    @BeforeAll
    static void initSigningKey() throws Exception {
        rsaKey = new RSAKeyGenerator(2048).keyID("federated-test-key").generate();
    }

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
    void federatedRequestSharesSingleLookupAcrossAuthAndAuthorization() throws Exception {
        String issuerPath = "/oidc-" + UUID.randomUUID();
        String issuer = "http://localhost:" + wireMockServer.port() + issuerPath;
        String audience = "terrakube-federated-e2e";

        wireMockServer.stubFor(WireMock.get(WireMock.urlEqualTo(issuerPath + "/.well-known/openid-configuration"))
                .willReturn(WireMock.okJson("{\"issuer\":\"" + issuer + "\",\"jwks_uri\":\"" + issuer + "/jwks\"}")));
        wireMockServer.stubFor(WireMock.get(WireMock.urlEqualTo(issuerPath + "/jwks"))
                .willReturn(WireMock.okJson(new JWKSet(rsaKey.toPublicJWK()).toString())));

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
            String bearer = jwt.serialize();

            assertEquals(1L, countFederatedLookups(WORKSPACE_PATH, bearer),
                    "authentication and Elide authorization must share one request-scoped lookup");
            assertEquals(1L, countFederatedLookups(WORKSPACE_PATH + "?include=organization", bearer),
                    "attaching the organization must not add federated lookups");
            assertEquals(1L, countFederatedLookups(WORKSPACES_PATH + "?include=organization", bearer),
                    "listing workspaces with organization included must still perform one federated lookup");
        } finally {
            deleteFederatedWithClaims(federatedId);
        }
    }

    @Test
    void builtInTokensPerformZeroFederatedLookups() {
        assertEquals(0L, countFederatedLookups(WORKSPACE_PATH, generatePAT("TERRAKUBE_ADMIN")),
                "built-in Terrakube PAT tokens must short-circuit before querying the federated table");

        Job runningJob = newRunningJob(SIMPLE_ORGANIZATION, SIMPLE_WORKSPACE);
        try {
            assertEquals(0L, countFederatedLookups(WORKSPACE_PATH, generateExecutorToken(runningJob.getId())),
                    "built-in TerrakubeInternal tokens must short-circuit before querying the federated table");
        } finally {
            jobRepository.deleteById(runningJob.getId());
        }
    }

    @Test
    void findAllByIssuerUrlAndAudienceLoadsClaimsWithoutNPlusOne() {
        String issuer = "https://oidc.example.test/" + UUID.randomUUID();
        String audience = "terrakube-test";
        UUID federatedId = seedFederatedWithClaims(
                "oidc-provider-" + UUID.randomUUID(), issuer, audience,
                Map.of("claim_0", "value_0", "claim_1", "value_1", "claim_2", "value_2"));
        UUID secondFederatedId = seedFederatedWithClaims(
                "oidc-provider-empty-" + UUID.randomUUID(), issuer, audience, Map.of());

        try {
            Statistics statistics = entityManager.getEntityManagerFactory()
                    .unwrap(SessionFactory.class).getStatistics();
            statistics.setStatisticsEnabled(true);
            statistics.clear();
            List<Federated> found;
            long claimsFetches;
            long claimsLoads;
            try {
                // Runs outside a transaction (open-in-view=false): @EntityGraph must hydrate claims eagerly.
                found = federatedRepository.findAllByIssuerUrlAndAudience(issuer, audience);
                CollectionStatistics claimsStats = statistics.getCollectionStatistics(
                        Federated.class.getName() + ".claims");
                claimsFetches = claimsStats.getFetchCount();
                claimsLoads = claimsStats.getLoadCount();
            } finally {
                statistics.setStatisticsEnabled(false);
            }

            assertEquals(2, found.size(),
                    "LEFT JOIN must keep zero-claim credentials and deduplicate multi-claim root entities");
            Federated withClaims = found.stream()
                    .filter(f -> federatedId.equals(f.getId())).findFirst().orElseThrow();
            Federated withoutClaims = found.stream()
                    .filter(f -> secondFederatedId.equals(f.getId())).findFirst().orElseThrow();
            assertTrue(Persistence.getPersistenceUtil().isLoaded(withClaims, "claims"),
                    "claims collection must be initialized by @EntityGraph");
            assertTrue(Persistence.getPersistenceUtil().isLoaded(withoutClaims, "claims"),
                    "zero-claim collection must be initialized by @EntityGraph");
            assertEquals(0L, claimsFetches,
                    "findAllByIssuerUrlAndAudience must not trigger secondary Federated.claims fetches");
            assertEquals(2L, claimsLoads,
                    "findAllByIssuerUrlAndAudience must hydrate both Federated.claims collections in the joined query");
            assertEquals(3, withClaims.getClaims().size(),
                    "claims must be loaded and accessible outside a transaction");
            assertTrue(withoutClaims.getClaims().isEmpty(),
                    "zero-claim credential must still be returned so auth fails closed");

            // Verify Elide JSON:API and GraphQL still serialize lazy claims when requested.
            String pat = generatePAT("TERRAKUBE_ADMIN");
            given().headers("Authorization", "Bearer " + pat)
                    .when().get("/api/v1/federated/" + federatedId + "?include=claims")
                    .then().statusCode(HttpStatus.OK.value())
                    .body("included", hasSize(3));

            String graphQlQuery = String.format(
                    "{\"query\":\"{ federated(ids: [\\\"%s\\\"]) { edges { node { id name claims { edges { node { id claimKey claimValue } } } } } } }\"}",
                    federatedId);
            given().headers("Authorization", "Bearer " + pat, "Content-Type", "application/json")
                    .body(graphQlQuery)
                    .when().post("/graphql/api/v1")
                    .then().statusCode(HttpStatus.OK.value())
                    .body("data.federated.edges[0].node.id", equalTo(federatedId.toString()))
                    .body("data.federated.edges[0].node.claims.edges", hasSize(3));
        } finally {
            deleteFederatedWithClaims(federatedId, secondFederatedId);
        }
    }

    private UUID seedFederatedWithClaims(String name, String issuer, String audience, Map<String, String> claims) {
        return transactions.execute(status -> {
            Federated federated = new Federated();
            federated.setName(name);
            federated.setIssuerUrl(issuer);
            federated.setAudience(audience);
            entityManager.persist(federated);
            claims.forEach((key, value) -> {
                FederatedClaim claim = new FederatedClaim();
                claim.setClaimKey(key);
                claim.setClaimValue(value);
                claim.setFederated(federated);
                entityManager.persist(claim);
            });
            entityManager.flush();
            return federated.getId();
        });
    }

    private void deleteFederatedWithClaims(UUID... federatedIds) {
        List<UUID> ids = List.of(federatedIds);
        transactions.executeWithoutResult(status -> {
            entityManager.createQuery("DELETE FROM federated_claim c WHERE c.federated.id IN :ids")
                    .setParameter("ids", ids).executeUpdate();
            entityManager.createQuery("DELETE FROM federated f WHERE f.id IN :ids")
                    .setParameter("ids", ids).executeUpdate();
        });
    }

    private long countFederatedLookups(String path, String bearerToken) {
        clearInvocations(federatedRepository);
        given().headers("Authorization", "Bearer " + bearerToken)
                .when().get(path)
                .then().statusCode(HttpStatus.OK.value());
        return mockingDetails(federatedRepository).getInvocations().stream()
                .filter(invocation -> "findAllByIssuerUrlAndAudience".equals(invocation.getMethod().getName()))
                .count();
    }
}
