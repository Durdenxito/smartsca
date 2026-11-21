package com.smartsca;

import com.smartsca.adapter.outbound.python.*;
import com.smartsca.domain.component.PackageEcosystem;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class PythonRequirementsTests {
    @TempDir Path root;
    @Test void parsesPinnedRequirementsNormalizesNamesAndPreservesZeroVersions() {
        var pins = PinnedRequirements.parse("\uFEFF# comment\nRequests == 2.31.0 # pinned\nzope.interface==6.0\nA_pkg==0.0.0\n".getBytes(StandardCharsets.UTF_8));
        assertEquals(Map.of("requests", "2.31.0", "zope-interface", "6.0", "a-pkg", "0.0.0"), pins);
        assertThrows(UnsupportedOperationException.class, () -> pins.put("x", "1"));
        assertEquals("PyPI", PackageEcosystem.osv("pypi"));
        assertEquals("Maven", PackageEcosystem.osv("maven"));
        assertThrows(IllegalArgumentException.class, () -> PackageEcosystem.osv("unknown"));
    }
    @Test void rejectsUnsupportedOrAmbiguousInputInsteadOfSilentlyDroppingIt() {
        for (String text : List.of("", "# only comments", "requests>=2", "requests==2.*", "requests[security]==2", "requests==2; python_version>'3'", "-r other.txt", "-e .", "--index-url https://example.test", "x @ https://example.test/a.whl", "x==1\nX==1", "a_b==1\na-b==2", "x==1 \\\n y", "x==1\u0000"))
        {
            byte[] invalid = text.getBytes(StandardCharsets.UTF_8);
            assertThrows(IllegalArgumentException.class, () -> PinnedRequirements.parse(invalid), text);
        }
        byte[] oversized = new byte[PinnedRequirements.MAX_BYTES + 1];
        assertThrows(IllegalArgumentException.class, () -> PinnedRequirements.parse(oversized));
        assertThrows(IllegalArgumentException.class, () -> PinnedRequirements.parse(new byte[] {(byte) 0xc3, 0x28}));
        String many = java.util.stream.IntStream.range(0, 1001).mapToObj(i -> "pkg" + i + "==1").collect(java.util.stream.Collectors.joining("\n"));
        byte[] tooMany = many.getBytes(StandardCharsets.UTF_8);
        assertThrows(IllegalArgumentException.class, () -> PinnedRequirements.parse(tooMany));
    }
    @Test void handlesMaximumWhitespaceAndLongInvalidPinsWithinABoundedTime() {
        byte[] whitespace = (" ".repeat(200_000) + "\nrequests==2.31.0 # comment\n").getBytes(StandardCharsets.UTF_8);
        byte[] invalid = ("x==1" + " ".repeat(200_000) + "bad").getBytes(StandardCharsets.UTF_8);
        assertTimeoutPreemptively(java.time.Duration.ofSeconds(2), () -> {
            assertEquals("2.31.0", PinnedRequirements.parse(whitespace).get("requests"));
            assertThrows(IllegalArgumentException.class, () -> PinnedRequirements.parse(invalid));
        });
    }
    @Test void acceptsSupportedReleaseSuffixesAndRejectsUnspecifiedVersions() {
        for (String version : List.of("1", "0.0.0", "1.2rc1", "2.0a1", "2.0b2.post1.dev3", "3.0.post1", "4.0.dev2")) {
            byte[] pin = ("some.package==" + version).getBytes(StandardCharsets.UTF_8);
            assertEquals(version, PinnedRequirements.parse(pin).get("some-package"));
        }
        for (String version : List.of("1..2", "1.2+local", "1.*", "1.2rc", "1.2.post", "1==2")) {
            byte[] pin = ("some-package==" + version).getBytes(StandardCharsets.UTF_8);
            assertThrows(IllegalArgumentException.class, () -> PinnedRequirements.parse(pin));
        }
    }
    @Test void verifiesManifestFingerprintAndDoesNotCopyOrExecutePythonCode() throws Exception {
        Path project = Files.createDirectories(root.resolve("python-demo"));
        Files.writeString(project.resolve("requirements.txt"), "requests==2.31.0\n");
        Files.writeString(project.resolve("setup.py"), "raise Exception('must never execute')");
        var source = new IPythonProjectSource(root);
        var config = IPythonProjectSource.defaults();
        var identity = source.validate("python-demo", config);
        assertEquals("pypi", identity.ecosystem());
        assertThrows(IllegalArgumentException.class, () -> source.validate("../outside", config));
        var mavenDefaults = com.smartsca.domain.analysis.AnalysisConfiguration.defaults();
        assertThrows(IllegalArgumentException.class, () -> source.validate("python-demo", mavenDefaults));
        Path copy = Files.createDirectory(root.resolve("copy"));
        source.snapshot(identity, config, copy);
        assertEquals("requests==2.31.0\n", Files.readString(copy.resolve("requirements.txt")));
        assertFalse(Files.exists(copy.resolve("setup.py")));
        var graph = new IPythonDependencyResolver(source).resolve(identity, config);
        assertEquals(1, graph.edges().size());
        assertEquals("requests", graph.componentsInScopes(Set.of("runtime")).getFirst().name());
        assertTrue(graph.components().containsKey("pkg:pypi/requests@2.31.0"));
        assertTrue(graph.componentsInScopes(Set.of("test")).isEmpty());
        assertEquals(1, graph.routes("pkg:pypi/requests@2.31.0", ".", 0).routes().size());
        Files.writeString(project.resolve("requirements.txt"), "requests==2.32.0");
        var resolver = new IPythonDependencyResolver(source);
        assertThrows(IllegalArgumentException.class, () -> resolver.resolve(identity, config));
    }
    @Test void selectsTheResolverByPersistedEcosystemAndKeepsLegacyProjectsMaven() {
        var python = new com.smartsca.domain.analysis.ClsProject("p", "p", "s", "h", Set.of("."), Set.of(), "pypi");
        var maven = new com.smartsca.domain.analysis.ClsProject("m", "m", "s", "h", Set.of("."), Set.of());
        var calls = new ArrayList<String>();
        var selecting = new com.smartsca.application.service.ServicioSelectingDependencyResolver(Map.of(
            "maven", (p, c) -> { calls.add("maven"); return null; },
            "pypi", (p, c) -> { calls.add("pypi"); return null; }));
        selecting.resolve(python, IPythonProjectSource.defaults());
        selecting.resolve(maven, com.smartsca.domain.analysis.AnalysisConfiguration.defaults());
        assertEquals(List.of("pypi", "maven"), calls);
        var unsupported = new com.smartsca.application.service.ServicioSelectingDependencyResolver(Map.of());
        var pythonDefaults = IPythonProjectSource.defaults();
        assertThrows(IllegalArgumentException.class, () -> unsupported.resolve(python, pythonDefaults));
    }
}
