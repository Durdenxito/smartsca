package com.smartsca;

import com.smartsca.application.port.inbound.IStartAnalysisUseCase;
import com.smartsca.application.port.outbound.IAnalysisRepository;
import com.smartsca.domain.analysis.*;
import java.util.*;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;

/** Removing the export feature must preserve saved graphs, ownership and historical bytes. */
@org.junit.jupiter.api.Tag("integration")
@EnabledIfEnvironmentVariable(named = "SMARTSCA_TEST_DB_URL", matches = ".+")
class RetiredArtifactIntegrationTests {
    private final AuthenticatedHttp owner = new AuthenticatedHttp();
    private final AuthenticatedHttp stranger = new AuthenticatedHttp();
    private final JsonMapper json = JsonMapper.builder().build();
    private ConfigurableApplicationContext start() {
        return SpringApplication.run(SmartScaApplication.class, "--server.port=0", "--smartsca.worker.enabled=false", "--smartsca.enrichment.enabled=false",
            "--logging.level.root=WARN", "--spring.main.banner-mode=off", "--spring.datasource.url=" + System.getenv("SMARTSCA_TEST_DB_URL"),
            "--spring.datasource.username=" + System.getenv("SMARTSCA_DB_USER"), "--spring.datasource.password=" + System.getenv("SMARTSCA_DB_PASSWORD"));
    }
    @Test void removedEndpointsLeaveGraphsAndHistoricalArtifactsIntactAcrossRestart() throws Exception {
        UUID id; String storedGraph; String content = "{\"legacy\":true}";
        try (var server = start()) {
            var repository = server.getBean(IAnalysisRepository.class);
            id = owner.asUser(server, () -> server.getBean(IStartAnalysisUseCase.class).start("maven-basic", null));
            var running = repository.claimNextPending().orElseThrow();
            while (!running.id().equals(id)) {
                repository.finish(running.finished(AnalysisStatus.FALLIDO, "TEST", List.of(), Map.of(), null, null, null, null));
                running = repository.claimNextPending().orElseThrow();
            }
            var graph = VulnerabilityEnrichmentTests.graph();
            var artifact = new AnalysisArtifact("1.6", Instant.now(), AnalysisArtifact.digest(content), content);
            // Simulate a historical row using the retained storage compatibility mapping.
            repository.finish(running.finished(AnalysisStatus.FINALIZADO, "RESULTADOS_DISPONIBLES", List.of(), Map.of(), graph, null, null, null), artifact);
            storedGraph = json.writeValueAsString(graph);
            String base = "/api/analyses/" + id;
            for (String suffix : List.of("/sbom", "/sbom/status")) assertEquals(404, owner.call(server, base + suffix, null).statusCode());
            var neighborhood = owner.call(server, base + "/graph?module=.", null);
            assertEquals(200, neighborhood.statusCode(), neighborhood.body());
            assertEquals(graph.rootsByModule().get("."), json.readTree(neighborhood.body()).path("focus").path("purl").asString());
            assertEquals(404, stranger.call(server, base + "/graph?module=.", null).statusCode());
            assertEquals(json.readValue(storedGraph, com.smartsca.domain.component.DependencyGraph.class),
                json.treeToValue(json.readTree(owner.call(server, base + "/resolution", null).body()).path("dependencyGraph"), com.smartsca.domain.component.DependencyGraph.class));
            assertEquals(200, owner.call(server, base + "/export", null).statusCode());
            repository.finish(repository.get(id).orElseThrow());
            assertEquals(content, repository.readSbom(id).orElseThrow().content());
        }
        try (var server = start()) {
            String base = "/api/analyses/" + id;
            assertEquals(json.readValue(storedGraph, com.smartsca.domain.component.DependencyGraph.class),
                json.treeToValue(json.readTree(owner.call(server, base + "/resolution", null).body()).path("dependencyGraph"), com.smartsca.domain.component.DependencyGraph.class));
            assertEquals(404, owner.call(server, base + "/sbom", null).statusCode());
            var jdbc = new JdbcTemplate(server.getBean(javax.sql.DataSource.class));
            assertEquals(content, jdbc.queryForObject("SELECT content FROM analysis_artifacts WHERE analysis_id=?", String.class, id));
        }
    }
}
