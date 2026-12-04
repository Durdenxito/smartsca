package com.smartsca.adapter.outbound.python;

import com.smartsca.domain.analysis.ClsProject;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PipGraphTests {
    private static final Map<String, String> PINS = Map.of("requests", "2.31.0");
    private final ClsProject project = new ClsProject("p", "Python", "zip:p", "requirements-sha256:" + "a".repeat(64), Set.of("."), Set.of(), "pypi");
    private static final String GRAPH = """
        {"packages":[{"name":"requests","version":"2.31.0","requested":true},{"name":"urllib3","version":"2.0.0","requested":false}],
         "edges":[["requests","urllib3"]],"python":"3.12.12","platform":"linux","pip":"26.3"}
        """;
    @Test void distinguishesDeclaredAndTransitiveRelationsInTheSharedGraph() {
        var graph = IPipDependencyResolver.parse(GRAPH, project, PINS);
        assertEquals(2, graph.componentsInScopes(Set.of("runtime")).size());
        assertTrue(graph.contextsOf("pkg:pypi/requests@2.31.0").iterator().next().direct());
        assertFalse(graph.contextsOf("pkg:pypi/urllib3@2.0.0").iterator().next().direct());
        assertEquals(2, graph.routes("pkg:pypi/urllib3@2.0.0", ".", 0).routes().getFirst().steps().size());
    }
    @Test void rejectsMissingDeclarationsBrokenRelationsAndInvalidPackageNames() {
        assertThrows(IllegalArgumentException.class, () -> IPipDependencyResolver.parse(GRAPH, project, Map.of("missing", "1")));
        assertThrows(IllegalArgumentException.class, () -> IPipDependencyResolver.parse(GRAPH.replace("[\"requests\",\"urllib3\"]", "[\"requests\",\"unknown\"]"), project, PINS));
        assertThrows(IllegalArgumentException.class, () -> IPipDependencyResolver.parse(GRAPH.replace("urllib3", "../bad"), project, PINS));
        String oversized = GRAPH.replace("urllib3", "a-".repeat(100000) + "a");
        assertTimeoutPreemptively(java.time.Duration.ofSeconds(2), () ->
            assertThrows(IllegalArgumentException.class, () -> IPipDependencyResolver.parse(oversized, project, PINS)));
    }
    @Test void metricsAndFiltersDistinguishResolvedPythonFromHistoricalDeclaredInventories() {
        var graph = IPipDependencyResolver.parse(GRAPH, project, PINS);
        var repository = org.mockito.Mockito.mock(com.smartsca.application.port.outbound.IAnalysisRepository.class);
        UUID id = UUID.randomUUID(), owner = UUID.randomUUID();
        var input = new com.smartsca.application.port.inbound.IGetAnalysisMetricsUseCase.Input("Python", "p", "pypi", "zip:p", project.analyzedReference(),
            Set.of("."), Set.of("runtime"), com.smartsca.domain.analysis.AnalysisStatus.FINALIZADO, java.time.Instant.now(), java.time.Instant.now(), graph, null);
        org.mockito.Mockito.when(repository.readMetrics(id, owner)).thenReturn(Optional.of(input));
        var service = new com.smartsca.application.service.ServicioAnalysisMetrics(repository, () -> owner);
        var metrics = service.metrics(id, null, null, .1);
        assertEquals(2, metrics.dependencies());
        assertEquals(1, metrics.direct());
        assertEquals(1, metrics.transitive());
        assertNull(metrics.findings());
        assertEquals("requests", service.dependencies(id, null, null, null, true, null, 0).items().getFirst().component().name());
        assertEquals("urllib3", service.dependencies(id, null, null, null, false, null, 0).items().getFirst().component().name());
    }
    @Test void rejectsOversizedInvalidAndAmbiguousReportsInsteadOfSavingAnIncompleteInventory() {
        var invalid = new ArrayList<String>(List.of("{}", GRAPH.replace("\"packages\":[", "\"packages\":false,\"unused\":["),
            GRAPH.replace("\"version\":\"2.0.0\"", "\"version\":\"bad%version\""),
            GRAPH.replace("\"name\":\"urllib3\"", "\"name\":\"requests\""),
            GRAPH.replace("[\"requests\",\"urllib3\"]", "[\"requests\"]"),
            GRAPH.replace("[\"requests\",\"urllib3\"]", "[\"requests\",\"urllib3\",\"extra\"]")));
        invalid.add("{\"packages\":[" + String.join(",", Collections.nCopies(1001, "{}")) + "],\"edges\":[]}");
        invalid.add(GRAPH.replace("[[\"requests\",\"urllib3\"]]", "[" + String.join(",", Collections.nCopies(20001, "[]")) + "]"));
        invalid.add("{\"packages\":[],\"edges\":[]}");
        for (String data : invalid)
            assertThrows(IllegalArgumentException.class, () -> IPipDependencyResolver.parse(data, project, PINS));
    }
    @Test void cleanupPreservesAnInterruptionWithoutMaskingTheOriginalSnapshotFailure() throws Exception {
        var source = org.mockito.Mockito.mock(com.smartsca.application.port.outbound.IProjectSource.class);
        org.mockito.Mockito.doThrow(new IllegalArgumentException("snapshot failed")).when(source)
            .snapshot(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any());
        var process = org.mockito.Mockito.mock(Process.class);
        org.mockito.Mockito.when(process.getInputStream()).thenReturn(new java.io.ByteArrayInputStream(new byte[0]));
        org.mockito.Mockito.when(process.waitFor(org.mockito.ArgumentMatchers.anyLong(), org.mockito.ArgumentMatchers.eq(java.util.concurrent.TimeUnit.SECONDS)))
            .thenThrow(new InterruptedException("cleanup interrupted"));
        var config = new com.smartsca.domain.analysis.AnalysisConfiguration(Set.of("."), Set.of(), Set.of("runtime"), IPipDependencyResolver.ENVIRONMENT, null);
        try (var construction = org.mockito.Mockito.mockConstruction(ProcessBuilder.class, (builder, context) -> {
            org.mockito.Mockito.when(builder.redirectErrorStream(true)).thenReturn(builder);
            org.mockito.Mockito.when(builder.start()).thenReturn(process);
        })) {
            var resolver = new IPipDependencyResolver(source);
            var error = assertThrows(IllegalArgumentException.class, () -> resolver.resolve(project, config));
            assertEquals("snapshot failed", error.getMessage());
            assertTrue(Thread.currentThread().isInterrupted());
        } finally { Thread.interrupted(); }
    }
}
