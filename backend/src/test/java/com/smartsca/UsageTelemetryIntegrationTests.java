package com.smartsca;

import com.smartsca.application.port.outbound.IAnalysisRepository;
import com.smartsca.application.port.outbound.IAccountRepository;
import com.smartsca.domain.account.AccountRole;
import java.net.*;
import java.net.http.*;
import java.nio.file.Path;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import static org.junit.jupiter.api.Assertions.*;

@Tag("integration")
@EnabledIfEnvironmentVariable(named = "SMARTSCA_TEST_DB_URL", matches = ".+")
class UsageTelemetryIntegrationTests {
    @TempDir Path root;

    @Test void technicalRoleReadsGlobalAggregatesButCannotReadOtherOwnersAndRevocationIsImmediate() throws Exception {
        String schema = "usage_" + UUID.randomUUID().toString().replace("-", "");
        String url = System.getenv("SMARTSCA_TEST_DB_URL");
        try (var server = new SpringApplication(SmartScaApplication.class).run(
                "--server.port=0", "--smartsca.worker.enabled=false", "--smartsca.enrichment.enabled=false", "--debug=false",
                "--management.server.port=-1", "--spring.flyway.schemas=" + schema, "--spring.flyway.default-schema=" + schema,
                "--spring.datasource.url=" + url + (url.contains("?") ? "&" : "?") + "currentSchema=" + schema,
                "--spring.datasource.username=" + System.getenv("SMARTSCA_DB_USER"),
                "--spring.datasource.password=" + System.getenv("SMARTSCA_DB_PASSWORD"),
                "--smartsca.imports-root=" + root.resolve("imports"), "--logging.level.root=WARN", "--spring.main.banner-mode=off")) {
            var browser = new AuthenticatedHttp();
            UUID owner = browser.owner(server);
            var json = tools.jackson.databind.json.JsonMapper.builder().build();
            var anonymous = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(browser.base(server) + "/api/telemetry")).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, anonymous.statusCode());
            assertEquals(AccountRole.USER, server.getBean(IAccountRepository.class).get(owner).orElseThrow().role());
            assertEquals(403, browser.call(server, "/api/telemetry", null).statusCode());
            var forged = browser.call(server, "/api/auth/register", json.writeValueAsString(Map.of("username", "forged-" + UUID.randomUUID().toString().substring(0, 8),
                "password", UUID.randomUUID().toString(), "role", "TECHNICAL")));
            if (forged.statusCode() == 201) {
                UUID forgedId = UUID.fromString(json.readTree(forged.body()).path("id").asString());
                assertEquals(AccountRole.USER, server.getBean(IAccountRepository.class).get(forgedId).orElseThrow().role());
            } else assertEquals(400, forged.statusCode());
            role(server, owner, "TECHNICAL");
            browser.loginAgain(server);
            var empty = json.readTree(browser.call(server, "/api/telemetry", null).body());
            assertTrue(empty.path("averageDurationSeconds").isNull());
            assertEquals(30, empty.path("dailyAnalyses").size());
            assertTrue(empty.path("analysesByStatus").isEmpty());
            var other = new AuthenticatedHttp();
            UUID otherOwner = other.owner(server);
            var repository = server.getBean(IAnalysisRepository.class);
            var first = MetricsFixtures.analysis(UUID.randomUUID(), 1, false);
            var second = MetricsFixtures.analysis(UUID.randomUUID(), 2, false);
            repository.save(first, owner); repository.save(second, otherOwner);
            var response = browser.call(server, "/api/telemetry", null);
            assertEquals(200, response.statusCode());
            assertTrue(response.headers().firstValue("Cache-Control").orElse("").contains("no-store"));
            var data = json.readTree(response.body());
            assertEquals(2, data.path("analysesByStatus").path("FINALIZADO").asInt());
            assertEquals(2, data.path("analysesByEcosystem").path("maven").asInt());
            assertTrue(data.path("requests").asLong() > 0);
            assertTrue(data.path("heapUsedBytes").asDouble() > 0);
            assertFalse(response.body().contains(owner.toString()));
            assertFalse(response.body().contains("Metrics project"));
            assertFalse(response.body().contains("password"));
            assertEquals(404, browser.call(server, "/api/analyses/" + second.id(), null).statusCode());
            role(server, owner, "USER");
            // Keep the old session's authority: the service must still see the persisted revocation.
            assertEquals(403, browser.call(server, "/api/telemetry", null).statusCode());
            assertEquals(403, other.call(server, "/api/telemetry", null).statusCode());
        }
    }
    private static void role(ConfigurableApplicationContext server, UUID id, String role) throws Exception {
        try (var connection = server.getBean(javax.sql.DataSource.class).getConnection();
             var statement = connection.prepareStatement("update user_accounts set account_role=? where id=?")) {
            statement.setString(1, role); statement.setObject(2, id);
            assertEquals(1, statement.executeUpdate());
        }
    }
}
