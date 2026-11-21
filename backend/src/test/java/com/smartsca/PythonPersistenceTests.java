package com.smartsca;

import com.smartsca.application.port.inbound.*;
import com.smartsca.application.port.outbound.IAnalysisRepository;
import com.smartsca.domain.analysis.*;
import java.nio.file.Path;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;

/** Real HTTP, CSRF, PostgreSQL, worker, projections and restart; no Python execution or external API. */
@EnabledIfEnvironmentVariable(named = "SMARTSCA_TEST_DB_URL", matches = ".+")
@org.junit.jupiter.api.Tag("integration")
class PythonPersistenceTests {
    @TempDir Path root;
    private final AuthenticatedHttp http = new AuthenticatedHttp();
    private final JsonMapper json = JsonMapper.builder().build();
    private final String schema = "python_test_" + UUID.randomUUID().toString().replace("-", "");
    private ConfigurableApplicationContext start() {
        return SpringApplication.run(SmartScaApplication.class, "--server.port=0", "--smartsca.worker.enabled=false", "--smartsca.enrichment.enabled=false",
            "--smartsca.imports-root=" + root.resolve("imports"), "--logging.level.root=WARN", "--spring.main.banner-mode=off",
            "--spring.flyway.schemas=" + schema, "--spring.flyway.default-schema=" + schema,
            "--spring.datasource.url=" + System.getenv("SMARTSCA_TEST_DB_URL") + (System.getenv("SMARTSCA_TEST_DB_URL").contains("?") ? "&" : "?") + "currentSchema=" + schema,
            "--spring.datasource.username=" + System.getenv("SMARTSCA_DB_USER"),
            "--spring.datasource.password=" + System.getenv("SMARTSCA_DB_PASSWORD"));
    }
    @Test void importsExecutesExportsAndReopensAnOwnedPythonAnalysisAcrossRestart() throws Exception {
        String id, projectId, sbom, saved;
        try (var server = start()) {
            var bad = http.zip(server, "invalid.zip", ProjectImportTests.archive(Map.of("requirements.txt", "-e .")));
            assertEquals(400, bad.statusCode(), bad.body());
            var upload = http.zip(server, "python-service.zip", ProjectImportTests.archive(Map.of("requirements.txt", "Flask==2.2.0\nrequests==2.31.0\n", "setup.py", "raise Exception('not executable')")));
            assertEquals(201, upload.statusCode(), upload.body());
            var project = json.readTree(upload.body()); projectId = project.path("id").asString();
            assertEquals("pypi", project.path("ecosystem").asString());
            assertEquals("python-service", project.path("name").asString());
            var other = new AuthenticatedHttp();
            assertEquals(404, other.call(server, "/api/analyses/" + UUID.randomUUID(), null).statusCode());
            assertEquals(404, other.call(server, "/api/analyses", json.writeValueAsString(Map.of("projectId", projectId))).statusCode());
            var wrong = http.call(server, "/api/analyses", json.writeValueAsString(Map.of("projectId", projectId, "configuration", AnalysisConfiguration.defaults())));
            assertEquals(400, wrong.statusCode(), wrong.body());
            var accepted = http.call(server, "/api/analyses", json.writeValueAsString(Map.of("projectId", projectId)));
            assertEquals(202, accepted.statusCode(), accepted.body()); id = json.readTree(accepted.body()).path("id").asString();
            var repository = server.getBean(IAnalysisRepository.class);
            server.getBean(IRunPendingAnalysesUseCase.class).runPending(1);
            UUID analysisId = UUID.fromString(id);
            org.awaitility.Awaitility.await().atMost(java.time.Duration.ofSeconds(20)).untilAsserted(() ->
                assertNotNull(repository.get(analysisId).orElseThrow().finishedAt()));
            var result = repository.get(UUID.fromString(id)).orElseThrow();
            assertPythonSnapshot(result);
            assertReadProjections(server, id);
            var exported = json.readTree(http.call(server, "/api/analyses/" + id + "/export", null).body());
            assertEquals("2.0", exported.path("schemaVersion").asString());
            assertTrue(exported.path("limitations").toString().contains("transitivas"));
            var invalidGraph = http.call(server, "/api/analyses/" + id + "/graph?module=other", null);
            assertEquals(400, invalidGraph.statusCode());
            sbom = http.call(server, "/api/analyses/" + id + "/sbom", null).body();
            assertTrue(sbom.contains("pkg:pypi/requests@2.31.0"));
            assertTrue(sbom.contains("declared dependencies only"));
            assertEquals(404, other.call(server, "/api/analyses/" + id + "/export", null).statusCode());
            saved = http.call(server, "/api/analyses/" + id, null).body();
            assertEquals(json.readTree(saved), exported.path("analysis"));
        }
        try (var restarted = start()) {
            assertEquals(json.readTree(saved), json.readTree(http.call(restarted, "/api/analyses/" + id, null).body()));
            assertEquals(sbom, http.call(restarted, "/api/analyses/" + id + "/sbom", null).body());
            assertTrue(http.call(restarted, "/api/projects", null).body().contains(projectId));
            assertTrue(http.call(restarted, "/api/analyses?projectId=" + projectId, null).body().contains(id));
        }
    }
    private static void assertPythonSnapshot(ClsAnalysis result) {
        assertEquals(AnalysisStatus.FINALIZADO, result.status(), result.diagnostics().toString());
        assertEquals("pypi", result.project().ecosystem());
        assertEquals(Set.of("runtime"), result.configuration().scopes());
        assertFalse(result.environmentVersions().containsKey("maven"));
        assertEquals(2, result.dependencyGraph().componentsInScopes(Set.of("runtime")).size());
        assertTrue(result.dependencyGraph().components().containsKey("pkg:pypi/flask@2.2.0"));
        assertTrue(result.diagnostics().stream().anyMatch(s -> s.contains("transitivas")));
    }
    private void assertReadProjections(ConfigurableApplicationContext server, String id) throws Exception {
        for (String path : List.of("status", "resolution", "sources", "inventory", "interpretation", "graph?module=.")) {
            assertEquals(200, http.call(server, "/api/analyses/" + id + "/" + path, null).statusCode(), path);
        }
    }

}
