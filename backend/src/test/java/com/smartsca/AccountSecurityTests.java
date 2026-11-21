package com.smartsca;

import com.smartsca.application.port.outbound.*;
import com.smartsca.domain.analysis.*;
import com.smartsca.adapter.outbound.sbom.ICycloneDxSbomExporter;
import java.net.*;
import java.net.http.*;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;

/** Real HTTP, session cookies, Spring Security, parameterized SQL and PostgreSQL ownership. */
@EnabledIfEnvironmentVariable(named = "SMARTSCA_TEST_DB_URL", matches = ".+")
@org.junit.jupiter.api.Tag("integration")
class AccountSecurityTests {
    @TempDir Path root;
    private final JsonMapper json = JsonMapper.builder().build();
    private ConfigurableApplicationContext start(String... extra) {
        var arguments = new ArrayList<>(List.of("--server.port=0", "--smartsca.worker.enabled=false", "--smartsca.enrichment.enabled=false",
            "--smartsca.imports-root=" + root.resolve("imports"), "--logging.level.root=WARN", "--spring.main.banner-mode=off",
            "--spring.datasource.url=" + System.getenv("SMARTSCA_TEST_DB_URL"), "--spring.datasource.username=" + System.getenv("SMARTSCA_DB_USER"),
            "--spring.datasource.password=" + System.getenv("SMARTSCA_DB_PASSWORD")));
        arguments.addAll(List.of(extra));
        return SpringApplication.run(SmartScaApplication.class, arguments.toArray(String[]::new));
    }
    @Test void registrationHashesWithIndependentSaltsAndLoginRejectsInjectionAndMissingCsrf() throws Exception {
        try (var server = start()) {
            var browser = new AuthenticatedHttp();
            assertEquals(200, browser.raw(server, "/api/auth/me", null, null, false).statusCode());
            assertTrue(json.readTree(browser.raw(server, "/api/auth/me", null, null, false).body()).path("account").isNull());
            var initialCsrf = browser.raw(server, "/api/auth/csrf", null, null, false);
            String anonymousCookie = initialCsrf.headers().firstValue("Set-Cookie").orElseThrow().split(";", 2)[0];
            String password = "A long test phrase with spaces!";
            String username = "hash-" + UUID.randomUUID().toString().substring(0, 8);
            String body = json.writeValueAsString(Map.of("username", username, "password", password));
            assertEquals(403, browser.raw(server, "/api/auth/register", body, "application/json", false).statusCode());
            var created = browser.raw(server, "/api/auth/register", body, "application/json", true);
            assertEquals(201, created.statusCode(), created.body());
            assertEquals(username, json.readTree(created.body()).path("username").asString());
            assertEquals(username, json.readTree(created.body()).path("displayName").asString());
            assertFalse(created.body().contains("password"));
            assertEquals(409, browser.raw(server, "/api/auth/register", body, "application/json", true).statusCode());
            assertEquals(400, browser.raw(server, "/api/auth/register", json.writeValueAsString(Map.of("username", "a' OR 1=1 --", "password", password)), "application/json", true).statusCode());
            for (String bad : List.of("a!", "x".repeat(129), " ".repeat(20))) {
                assertEquals(400, browser.raw(server, "/api/auth/register", json.writeValueAsString(Map.of("username", "safe-" + UUID.randomUUID().toString().substring(0, 8), "password", bad)), "application/json", true).statusCode());
            }
            var accounts = server.getBean(IAccountRepository.class);
            var hash = accounts.local(username).orElseThrow().passwordHash();
            assertTrue(hash.startsWith("{pbkdf2-sha256-v1}")); assertFalse(hash.contains(password));
            assertTrue(server.getBean(PasswordEncoder.class).matches(password, hash));
            var other = accounts.register("salt-" + UUID.randomUUID().toString().substring(0, 8), "Second", server.getBean(PasswordEncoder.class).encode(password));
            assertNotEquals(hash, accounts.local(other.username()).orElseThrow().passwordHash());
            String form = "username=" + username + "&password=" + URLEncoder.encode(password, java.nio.charset.StandardCharsets.UTF_8);
            assertEquals(403, browser.raw(server, "/api/auth/login", form, "application/x-www-form-urlencoded", false).statusCode());
            var failed = browser.raw(server, "/api/auth/login", "username=" + username + "&password=this-is-an-incorrect-password", "application/x-www-form-urlencoded", true);
            var missing = browser.raw(server, "/api/auth/login", "username=unknown-test&password=this-is-an-incorrect-password", "application/x-www-form-urlencoded", true);
            assertEquals(401, failed.statusCode()); assertEquals(failed.body(), missing.body());
            assertEquals(401, browser.raw(server, "/api/auth/login", "username=a%27%20OR%201%3D1--&password=this-is-an-incorrect-password", "application/x-www-form-urlencoded", true).statusCode());
            var login = browser.raw(server, "/api/auth/login", form, "application/x-www-form-urlencoded", true);
            assertEquals(200, login.statusCode(), login.body());
            assertFalse(login.body().contains("password"));
            assertEquals(username, json.readTree(browser.raw(server, "/api/auth/me", null, null, false).body()).path("account").path("username").asString());
            assertTrue(login.headers().firstValue("Cache-Control").orElseThrow().contains("no-store"));
            String cookie = login.headers().firstValue("Set-Cookie").orElseThrow();
            assertTrue(cookie.contains("HttpOnly")); assertTrue(cookie.contains("SameSite=Lax"));
            String sessionCookie = cookie.split(";", 2)[0];
            assertNotEquals(anonymousCookie, sessionCookie, "Login must rotate the session identifier");
            var token = json.readTree(initialCsrf.body());
            var staleToken = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(browser.base(server) + "/api/analyses"))
                .header("Cookie", sessionCookie).header(token.path("headerName").asString(), token.path("token").asString())
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString("{\"projectId\":\"maven-basic\"}")).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, staleToken.statusCode(), "Pre-login CSRF token must be cleared");
            assertEquals(200, browser.raw(server, "/api/auth/logout", "", "application/json", true).statusCode());
            var replayed = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(browser.base(server) + "/api/projects"))
                .header("Cookie", sessionCookie).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(401, replayed.statusCode(), "A captured cookie must not survive logout");
        }
    }
    @Test void privateHistoryProjectsEveryReadAndArtifactsRemainIsolatedAcrossAccountsAndRestart() throws Exception {
        var alice = new AuthenticatedHttp(); var bob = new AuthenticatedHttp();
        UUID id, legacy; String projectId;
        try (var server = start()) {
            UUID aliceId = alice.owner(server), bobId = bob.owner(server);
            assertNotEquals(aliceId, bobId);
            var imported = alice.zip(server, "private.zip", ProjectImportTests.archive(Map.of("pom.xml", ProjectImportTests.POM)));
            assertEquals(201, imported.statusCode(), imported.body()); projectId = json.readTree(imported.body()).path("id").asString();
            assertEquals(11, json.readTree(alice.call(server, "/api/projects", null).body()).path("projects").size());
            assertEquals(10, json.readTree(bob.call(server, "/api/projects", null).body()).path("projects").size());
            assertEquals(404, bob.call(server, "/api/analyses", json.writeValueAsString(Map.of("projectId", projectId))).statusCode());
            var created = alice.call(server, "/api/analyses", json.writeValueAsString(Map.of("projectId", projectId, "ownerId", bobId.toString())));
            assertEquals(202, created.statusCode(), created.body()); id = UUID.fromString(json.readTree(created.body()).path("id").asString());
            var repository = server.getBean(IAnalysisRepository.class);
            var running = repository.claimNextPending().orElseThrow();
            while (!running.id().equals(id)) { repository.finish(running.finished(AnalysisStatus.FALLIDO, "TEST", List.of(), Map.of(), null, null, null, null)); running = repository.claimNextPending().orElseThrow(); }
            var graph = VulnerabilityEnrichmentTests.graph();
            repository.finish(running.finished(AnalysisStatus.PARCIAL, "TEST", List.of(), Map.of(), graph, null, null, null), new ICycloneDxSbomExporter().generateAndValidate(running, graph));
            assertEquals(aliceId, new JdbcTemplate(server.getBean(javax.sql.DataSource.class)).queryForObject("select owner_id from analyses where id=?", UUID.class, id));
            legacy = UUID.randomUUID();
            repository.save(new ClsAnalysis(legacy, running.project(), running.configuration(), AnalysisStatus.PARCIAL, "LEGACY", Instant.now(), null, Instant.now(), "legacy", List.of(), Map.of(), graph, null, null, null));
            for (String suffix : List.of("", "/status", "/resolution", "/sources", "/inventory", "/components", "/graph?module=.", "/routes?purl=" + VulnerabilityEnrichmentTests.A.purl(), "/export", "/sbom/status", "/sbom")) {
                assertEquals(200, alice.call(server, "/api/analyses/" + id + suffix, null).statusCode(), suffix);
                var foreign = bob.call(server, "/api/analyses/" + id + suffix, null);
                assertEquals(404, foreign.statusCode(), suffix + ":" + foreign.body());
                assertFalse(foreign.body().contains(projectId));
                assertEquals(404, alice.call(server, "/api/analyses/" + legacy + suffix, null).statusCode(), "legacy " + suffix);
                assertEquals(401, HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(alice.base(server) + "/api/analyses/" + id + suffix)).build(), HttpResponse.BodyHandlers.ofString()).statusCode());
            }
            assertEquals(id.toString(), json.readTree(alice.call(server, "/api/analyses", null).body()).path("items").get(0).path("id").asString());
            assertEquals(0, json.readTree(bob.call(server, "/api/analyses", null).body()).path("items").size());
            assertEquals(400, bob.call(server, "/api/analyses?projectId=a%27%20OR%201%3D1", null).statusCode());
            assertEquals(0, json.readTree(bob.call(server, "/api/analyses?projectId=" + projectId, null).body()).path("items").size());
        }
        try (var restarted = start()) {
            assertEquals(200, alice.call(restarted, "/api/analyses/" + id + "/sbom", null).statusCode());
            assertEquals(404, bob.call(restarted, "/api/analyses/" + id + "/export", null).statusCode());
            assertEquals(404, alice.call(restarted, "/api/analyses/" + legacy, null).statusCode());
            assertEquals(11, json.readTree(alice.call(restarted, "/api/projects", null).body()).path("projects").size());
        }
    }
    @Test void logoutNeedsCsrfInvalidatesTheSessionAndCannotBeReplayed() throws Exception {
        try (var server = start()) {
            var browser = new AuthenticatedHttp(); browser.owner(server);
            assertEquals(403, browser.raw(server, "/api/auth/logout", "", "application/json", false).statusCode());
            assertEquals(200, browser.call(server, "/api/projects", null).statusCode());
            assertEquals(200, browser.raw(server, "/api/auth/logout", "", "application/json", true).statusCode());
            assertEquals(401, browser.raw(server, "/api/projects", null, null, false).statusCode());
            assertTrue(json.readTree(browser.raw(server, "/api/auth/me", null, null, false).body()).path("account").isNull());
        }
    }
    @Test void googleUsesVerifiedSubjectAndDoesNotMergeLocalAccountsByName() throws Exception {
        try (var server = start()) {
            var local = new AuthenticatedHttp(); UUID localId = local.owner(server);
            var repository = server.getBean(IAccountRepository.class);
            String subject = "test-" + UUID.randomUUID();
            var account = repository.google(subject, repository.get(localId).orElseThrow().username());
            assertNotEquals(localId, account.id()); assertNull(account.username()); assertEquals("GOOGLE", account.method());
            assertEquals(account.id(), repository.google(subject, "Renamed").id());
            assertNotEquals(account.id(), repository.google("other-" + UUID.randomUUID(), account.displayName()).id());
            assertFalse(json.readTree(local.call(server, "/api/auth/me", null).body()).path("googleAvailable").asBoolean());
            assertEquals(404, local.raw(server, "/api/login/oauth2/code/google?code=forged&state=forged", null, null, false).statusCode());
        }
    }
    @Test void googleRemainsDeferredEvenWhenConfigured() throws Exception {
        try (var server = start("--smartsca.auth.google.enabled=true", "--smartsca.auth.google.client-id=test-client",
            "--smartsca.auth.google.client-secret=test-secret", "--smartsca.auth.public-base-url=http://localhost:5173")) {
            var browser = new AuthenticatedHttp();
            assertFalse(json.readTree(browser.raw(server, "/api/auth/me", null, null, false).body()).path("googleAvailable").asBoolean());
            assertEquals(401, browser.raw(server, "/api/oauth2/authorization/google", null, null, false).statusCode());
            browser.call(server, "/api/projects", null);
            assertEquals(404, browser.raw(server, "/api/oauth2/authorization/google", null, null, false).statusCode());
            assertEquals(404, browser.raw(server, "/api/login/oauth2/code/google?code=forged&state=forged", null, null, false).statusCode());
        }
    }
    /* Google aplazado; recuperar esta prueba de protocolo cuando se retome la integración.
    @Test void preparedGoogleFlowUsesFixedCallbackStateNonceAndRejectsForgedCallbacks() throws Exception {
        // Protocol preparation only: dummy client credentials never call Google or authenticate a user.
        try (var server = start("--smartsca.auth.google.enabled=true", "--smartsca.auth.google.client-id=test-client",
            "--smartsca.auth.google.client-secret=test-secret", "--smartsca.auth.public-base-url=http://localhost:5173")) {
            var browser = new AuthenticatedHttp();
            var start = browser.raw(server, "/api/oauth2/authorization/google", null, null, false);
            assertEquals(302, start.statusCode());
            URI location = URI.create(start.headers().firstValue("Location").orElseThrow());
            assertEquals("accounts.google.com", location.getHost());
            var parameters = new HashMap<String, String>();
            for (String pair : location.getRawQuery().split("&")) {
                var parts = pair.split("=", 2); parameters.put(parts[0], URLDecoder.decode(parts[1], java.nio.charset.StandardCharsets.UTF_8));
            }
            assertEquals("http://localhost:5173/api/login/oauth2/code/google", parameters.get("redirect_uri"));
            assertFalse(parameters.get("state").isBlank()); assertFalse(parameters.get("nonce").isBlank());
            assertEquals(Set.of("openid", "profile"), Set.of(parameters.get("scope").split(" ")));
            assertFalse(location.toString().contains("test-secret"));
            var rejected = browser.raw(server, "/api/login/oauth2/code/google?code=forged&state=forged", null, null, false);
            assertEquals(302, rejected.statusCode());
            URI failure = URI.create(rejected.headers().firstValue("Location").orElseThrow());
            assertEquals("/", failure.getPath()); assertEquals("login?google=error", failure.getFragment());
            if (failure.isAbsolute()) assertEquals("127.0.0.1", failure.getHost());
            assertTrue(json.readTree(browser.raw(server, "/api/auth/me", null, null, false).body()).path("account").isNull());
        }
    }
    */
}
