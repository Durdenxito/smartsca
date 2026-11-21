package com.smartsca;

import com.smartsca.adapter.inbound.observability.OperationalTelemetry;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.servlet.http.HttpServletRequest;
import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.web.bind.annotation.*;
import static org.junit.jupiter.api.Assertions.*;

@Tag("integration")
@EnabledIfEnvironmentVariable(named = "SMARTSCA_TEST_DB_URL", matches = ".+")
class OperationalIntegrationTests {
    @TempDir Path root;

    @RestController
    @ConditionalOnProperty(name="smartsca.test.session-expiry", havingValue="true")
    static class ExpiringTestSession {
        @PostMapping("/api/testing/expire-session") void expire(HttpServletRequest request) {
            request.getSession(false).setMaxInactiveInterval(1);
        }
    }

    @Test void expiresRealSessionsAndExportsOnlyPrivateMetricsWithSafeCorrelatedLogs() throws Exception {
        int port;
        try (var socket = new java.net.ServerSocket(0, 0, InetAddress.getLoopbackAddress())) { port = socket.getLocalPort(); }
        String schema = "ops_" + UUID.randomUUID().toString().replace("-", "");
        String url = System.getenv("SMARTSCA_TEST_DB_URL");
        Path log = Path.of("target/nonfunctional/operations-" + UUID.randomUUID(), "operations.jsonl").toAbsolutePath();
        try (var server = new SpringApplication(SmartScaApplication.class, ExpiringTestSession.class).run(
                "--server.port=" + port, "--management.server.port=0", "--smartsca.test.session-expiry=true",
                "--smartsca.worker.enabled=false", "--smartsca.enrichment.enabled=false", "--debug=false",
                "--spring.flyway.schemas=" + schema, "--spring.flyway.default-schema=" + schema,
                "--spring.datasource.url=" + url + (url.contains("?") ? "&" : "?") + "currentSchema=" + schema,
                "--spring.datasource.username=" + System.getenv("SMARTSCA_DB_USER"),
                "--spring.datasource.password=" + System.getenv("SMARTSCA_DB_PASSWORD"),
                "--smartsca.imports-root=" + root.resolve("imports"), "--logging.file.name=" + log,
                "--logging.logback.rollingpolicy.max-file-size=1KB",
                "--logging.logback.rollingpolicy.file-name-pattern=" + log.getParent().resolve("operations.%d{yyyy-MM-dd}.%i.jsonl"),
                "--logging.level.root=WARN", "--logging.level.com.smartsca.adapter.inbound.observability=INFO",
                "--spring.main.banner-mode=off")) {
            var browser = new AuthenticatedHttp();
            browser.owner(server);
            var response = browser.raw(server, "/api/projects?private-canary=never-log-this", null, null, false);
            assertEquals(200, response.statusCode());
            String correlation = response.headers().firstValue("X-Request-ID").orElseThrow();
            assertNotNull(UUID.fromString(correlation));
            var meters = server.getBean(MeterRegistry.class);
            assertEquals(1, meters.get("smartsca.authentication.events").tag("outcome", "login_success").counter().count());
            assertMetricsArePrivate(server, browser);
            assertEquals("30m", server.getEnvironment().getProperty("server.servlet.session.timeout"));
            assertEquals(200, browser.raw(server, "/api/testing/expire-session", "", "application/json", true).statusCode());
            org.awaitility.Awaitility.await().pollDelay(Duration.ofSeconds(2)).atMost(Duration.ofSeconds(6)).untilAsserted(() ->
                assertEquals(401, browser.raw(server, "/api/projects", null, null, false).statusCode()));
            for (int i=0; i<100; i++) server.getBean(OperationalTelemetry.class).authentication("login_failure");
            java.util.List<Path> files;
            try (var paths = Files.list(log.getParent())) { files = paths.filter(p -> p.toString().endsWith(".jsonl")).toList(); }
            assertTrue(files.size() > 1, "The reduced test file limit must cause real log rotation.");
            var content = new StringBuilder();
            for (Path file : files) content.append(Files.readString(file));
            String events = content.toString();
            assertTrue(events.contains(correlation));
            assertTrue(events.contains("event=authentication"));
            assertTrue(events.contains("requestId"));
            assertFalse(events.contains("never-log-this"));
            assertFalse(events.contains("private-canary"));
            var json = tools.jackson.databind.json.JsonMapper.builder().build();
            for (String line : events.lines().filter(s -> !s.isBlank()).toList()) assertTrue(json.readTree(line).has("@timestamp"));
        }
    }

    private static void assertMetricsArePrivate(ConfigurableApplicationContext server, AuthenticatedHttp browser) throws Exception {
        String ops = "http://127.0.0.1:" + server.getEnvironment().getProperty("local.management.port");
        var http = HttpClient.newHttpClient();
        var health = http.send(HttpRequest.newBuilder(URI.create(ops + "/actuator/health")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, health.statusCode());
        assertFalse(health.body().contains("components"));
        var metrics = http.send(HttpRequest.newBuilder(URI.create(ops + "/actuator/prometheus")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, metrics.statusCode());
        assertTrue(metrics.body().contains("jvm_memory_used_bytes"));
        assertTrue(metrics.body().contains("smartsca_authentication_events_total"));
        assertTrue(metrics.body().contains("http_server_requests_seconds_count"));
        assertNotEquals(200, http.send(HttpRequest.newBuilder(URI.create(ops + "/actuator/env")).build(), HttpResponse.BodyHandlers.discarding()).statusCode());
        assertNotEquals(200, browser.raw(server, "/actuator/prometheus", null, null, false).statusCode());
    }
}
