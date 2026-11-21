package com.smartsca;

import com.smartsca.application.port.inbound.IStartAnalysisUseCase;
import com.smartsca.application.port.outbound.IAnalysisRepository;
import com.smartsca.domain.analysis.*;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import static org.junit.jupiter.api.Assertions.*;

@Tag("system")
@EnabledIfEnvironmentVariable(named="SMARTSCA_TEST_DB_URL", matches=".+")
class OperationalSystemTests {
    @TempDir Path root;
    private record Sample(long nanos, int status, int items) {}

    @Test void measuresBoundedConcurrentHistoryReadsWithoutChangingSavedResults() throws Exception {
        String schema = "load_" + UUID.randomUUID().toString().replace("-", "");
        String url = System.getenv("SMARTSCA_TEST_DB_URL");
        try (var server = SpringApplication.run(SmartScaApplication.class, "--server.port=0", "--management.server.port=-1",
                "--smartsca.worker.enabled=false", "--smartsca.enrichment.enabled=false", "--debug=false",
                "--spring.flyway.schemas=" + schema, "--spring.flyway.default-schema=" + schema,
                "--spring.datasource.url=" + url + (url.contains("?") ? "&" : "?") + "currentSchema=" + schema,
                "--spring.datasource.username=" + System.getenv("SMARTSCA_DB_USER"),
                "--spring.datasource.password=" + System.getenv("SMARTSCA_DB_PASSWORD"),
                "--smartsca.imports-root=" + root.resolve("imports"), "--logging.level.root=WARN", "--spring.main.banner-mode=off")) {
            var http = new AuthenticatedHttp();
            var owner = http.owner(server);
            var repository = server.getBean(IAnalysisRepository.class);
            var first = http.asUser(server, () -> server.getBean(IStartAnalysisUseCase.class).start("maven-basic", null));
            var template = repository.get(first).orElseThrow();
            for (int i=0; i<29; i++) repository.save(new ClsAnalysis(UUID.randomUUID(), template.project(), template.configuration(),
                AnalysisStatus.FALLIDO, "REFERENCE", Instant.now(), Instant.now(), Instant.now(), "system-test", List.of(), Map.of(), null, null, null, null), owner);
            var json = tools.jackson.databind.json.JsonMapper.builder().build();
            List<Sample> samples = new ArrayList<>();
            try (var pool = Executors.newFixedThreadPool(5)) {
                var jobs = new ArrayList<Future<Sample>>();
                for (int i=0; i<20; i++) jobs.add(pool.submit(() -> {
                    long start = System.nanoTime();
                    var response = http.raw(server, "/api/analyses", null, null, false);
                    return new Sample(System.nanoTime()-start, response.statusCode(), json.readTree(response.body()).path("items").size());
                }));
                for (var job : jobs) samples.add(job.get(15, TimeUnit.SECONDS));
            }
            var durations = samples.stream().mapToDouble(s -> s.nanos()/1_000_000.0).sorted().toArray();
            long errors = samples.stream().filter(s -> s.status()!=200 || s.items()!=20).count();
            double p95 = durations[(int)Math.ceil(durations.length*.95)-1];
            Path output = Path.of("target/nonfunctional/history-load.json");
            Files.createDirectories(output.getParent());
            Files.writeString(output, json.writeValueAsString(Map.of("workload", "local-reference-not-production-capacity",
                "requests", samples.size(), "concurrency", 5, "storedAnalyses", 30, "errors", errors,
                "p50Ms", durations[9], "p95Ms", p95, "maxMs", durations[19], "p95BudgetMs", 5000)));
            assertEquals(0, errors);
            assertTrue(p95 < 5000, "Local history p95 exceeded the explicit 5000ms reference budget: " + p95);
            assertEquals(template, repository.get(first).orElseThrow());
        }
    }
}
