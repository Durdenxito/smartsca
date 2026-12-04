package com.smartsca;

import com.smartsca.adapter.outbound.python.*;
import com.smartsca.domain.analysis.AnalysisConfiguration;
import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

@Tag("system")
@org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable(named = "SMARTSCA_TEST_DOCKER", matches = "true")
class PythonResolutionSystemTests {
    @TempDir Path root;
    private AnalysisConfiguration configuration() {
        return new AnalysisConfiguration(Set.of("."), Set.of(), Set.of("runtime"), IPipDependencyResolver.ENVIRONMENT, null);
    }
    @Test void resolvesActualPyPiWheelsIncludingTransitiveDependenciesWithoutRunningProjectCode() throws Exception {
        Path projectRoot = Files.createDirectories(root.resolve("python-app"));
        Files.writeString(projectRoot.resolve("requirements.txt"), "requests==2.31.0\n");
        Files.writeString(projectRoot.resolve("setup.py"), "raise RuntimeError('never execute')");
        var source = new IPythonProjectSource(root);
        var project = source.validate("python-app", configuration());
        var graph = new IPythonDependencyResolver(source).resolve(project, configuration());
        assertTrue(graph.componentsInScopes(Set.of("runtime")).size() >= 5);
        assertTrue(graph.components().containsKey("pkg:pypi/requests@2.31.0"));
        var urllib = graph.components().values().stream().filter(c -> c.name().equals("urllib3")).findFirst().orElseThrow();
        assertTrue(graph.edges().stream().anyMatch(e -> e.parentPurl().equals("pkg:pypi/requests@2.31.0") && e.childPurl().equals(urllib.purl())));
        assertFalse(graph.contextsOf(urllib.purl()).iterator().next().direct());
    }
    @Test void conflictingPinsFailWithoutReturningADeclaredOnlySuccess() throws Exception {
        Path projectRoot = Files.createDirectories(root.resolve("conflict"));
        Files.writeString(projectRoot.resolve("requirements.txt"), "requests==2.31.0\nurllib3==1.20.0\n");
        var source = new IPythonProjectSource(root);
        var project = source.validate("conflict", configuration());
        var resolver = new IPythonDependencyResolver(source);
        assertThrows(IllegalArgumentException.class, () -> resolver.resolve(project, configuration()));
    }
}
