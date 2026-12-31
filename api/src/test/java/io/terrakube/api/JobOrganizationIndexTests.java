package io.terrakube.api;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockitoAnnotations;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

class JobOrganizationIndexTests extends ServerApplicationTests {

    private static final String ORGANIZATION_ID = "d9b58bd3-f3fc-4056-a026-1163297e80a8";

    @Autowired
    private DataSource dataSource;

    @BeforeEach
    void setup() {
        MockitoAnnotations.openMocks(this);
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
    }

    @Test
    void liquibaseCreatesCompositeOrganizationAndIdIndexOnJobTable() throws Exception {
        Map<Short, String> indexedColumns = new TreeMap<>();
        try (Connection connection = dataSource.getConnection()) {
            DatabaseMetaData metaData = connection.getMetaData();
            String tableName = metaData.storesUpperCaseIdentifiers() ? "JOB" : "job";
            try (ResultSet rs = metaData.getIndexInfo(connection.getCatalog(), null, tableName, false, false)) {
                while (rs.next()) {
                    String indexName = rs.getString("INDEX_NAME");
                    if (indexName != null && indexName.equalsIgnoreCase("idx_job_organization_id_id")) {
                        short ordinal = rs.getShort("ORDINAL_POSITION");
                        String columnName = rs.getString("COLUMN_NAME");
                        if (columnName != null) {
                            indexedColumns.put(ordinal, columnName.toLowerCase());
                        }
                    }
                }
            }
        }

        assertThat(List.copyOf(indexedColumns.values()))
                .containsExactly("organization_id", "id");
    }

    @Test
    void organizationJobsEndpointSupportsDescendingSort() {
        given()
                .headers("Authorization", "Bearer " + generatePAT("TERRAKUBE_ADMIN"))
                .when()
                .get("/api/v1/organization/" + ORGANIZATION_ID + "/job?sort=-id")
                .then()
                .statusCode(HttpStatus.OK.value());
    }
}
