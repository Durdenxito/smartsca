package com.smartsca;

import com.smartsca.adapter.outbound.*;
import com.smartsca.adapter.outbound.maven.IImportedProjectSource;
import com.smartsca.adapter.outbound.python.*;
import com.smartsca.adapter.outbound.osv.IOsvApiAdapter;
import com.smartsca.adapter.outbound.sbom.ICycloneDxSbomExporter;
import com.smartsca.application.port.outbound.*;
import com.smartsca.application.service.*;
import com.smartsca.domain.analysis.*;
import com.smartsca.domain.component.PackageEcosystem;
import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.eq;

@org.junit.jupiter.api.Tag("integration")
class PythonPipelineTests {
    @TempDir Path root;
    private final JsonMapper json = JsonMapper.builder().build();
    @Test void zipImportOwnedSnapshotAndMalformedManifestFailuresShareTheExistingBoundary() throws Exception {
        var source = new IImportedProjectSource(Path.of("../fixtures"), root.resolve("imports"));
        UUID owner = UUID.randomUUID();
        var project = source.importZip(new ByteArrayInputStream(ProjectImportTests.archive(Map.of("repo/requirements.txt", "Flask==2.2.0\n", "repo/setup.py", "raise Exception('never execute')"))), "python.zip", owner);
        assertEquals("pypi", project.ecosystem());
        assertTrue(project.sourceReference().endsWith(";requirements:repo/requirements.txt"));
        assertTrue(source.listProjects(owner).stream().anyMatch(p -> p.id().equals(project.id())));
        assertFalse(source.listProjects(UUID.randomUUID()).stream().anyMatch(p -> p.id().equals(project.id())));
        UUID otherOwner = UUID.randomUUID();
        var pythonDefaults = IPythonProjectSource.defaults();
        String projectId = project.id();
        assertThrows(NoSuchElementException.class, () -> source.validate(projectId, pythonDefaults, otherOwner));
        assertEquals(1, new IPythonDependencyResolver(source).resolve(project, IPythonProjectSource.defaults()).edges().size());
        for (String input : List.of("Flask>=2", "-r secrets.txt", "-e .")) {
            var invalidArchive = new ByteArrayInputStream(ProjectImportTests.archive(Map.of("requirements.txt", input)));
            assertThrows(IllegalArgumentException.class, () -> source.importZip(invalidArchive, "invalid.zip", owner));
        }
        assertEquals(1, source.listProjects(owner).stream().filter(p -> p.ecosystem().equals("pypi")).count());
        var escapingArchive = new ByteArrayInputStream(ProjectImportTests.archive(Map.of("../requirements.txt", "flask==2")));
        assertThrows(IllegalArgumentException.class, () -> source.importZip(escapingArchive, "escape.zip", owner));
    }
    @Test void selectsDefaultsWithoutReadingAnUnrelatedDamagedManifest() throws Exception {
        Path storage = root.resolve("imports");
        var source = new IImportedProjectSource(Path.of("../fixtures"), storage);
        UUID owner = UUID.randomUUID();
        var broken = source.importZip(new ByteArrayInputStream(ProjectImportTests.archive(Map.of("requirements.txt", "flask==2.2.0"))), "one.zip", owner);
        var valid = source.importZip(new ByteArrayInputStream(ProjectImportTests.archive(Map.of("requirements.txt", "requests==2.31.0"))), "two.zip", owner);
        Files.writeString(storage.resolve(broken.id()).resolve("requirements.txt"), "invalid>=1");
        var defaults = source.defaultConfiguration(valid.id(), owner);
        assertEquals("python-declared-v1", defaults.environmentId());
        assertEquals("pypi", source.validate(valid.id(), defaults, owner).ecosystem());
        assertEquals(AnalysisConfiguration.defaults(), source.defaultConfiguration("maven-basic", owner));
        var repository = mock(IAnalysisRepository.class);
        UUID request = new ServicioStartAnalysis(source, repository, "test", () -> owner).start(valid.id(), null);
        var saved = org.mockito.ArgumentCaptor.forClass(ClsAnalysis.class);
        verify(repository).save(saved.capture(), eq(owner));
        assertEquals(request, saved.getValue().id());
        assertEquals(valid.id(), saved.getValue().project().id());
        assertEquals(defaults, saved.getValue().configuration());
        UUID stranger = UUID.randomUUID();
        String id = valid.id();
        assertThrows(NoSuchElementException.class, () -> source.defaultConfiguration(id, stranger));
    }
    @Test void mixedProjectsRequireAnExactManifestAndPreserveMavenSelection() throws Exception {
        var source = new IImportedProjectSource(Path.of("../fixtures"), root.resolve("imports"));
        UUID owner = UUID.randomUUID();
        byte[] archive = ProjectImportTests.archive(Map.of("pom.xml", ProjectImportTests.POM, "requirements.txt", "Flask==2.2.0"));
        var exception = assertThrows(IProjectSource.PomSelectionRequiredException.class, () -> source.importZip(new ByteArrayInputStream(archive), "mixed.zip", owner));
        assertEquals(List.of("pom.xml", "requirements.txt"), exception.pomPaths());
        var python = source.importZip(new ByteArrayInputStream(archive), "mixed.zip", "requirements.txt", owner);
        var maven = source.importZip(new ByteArrayInputStream(archive), "mixed.zip", "pom.xml", owner);
        assertEquals("pypi", source.validate(python.id(), IPythonProjectSource.defaults(), owner).ecosystem());
        assertEquals("maven", source.validate(maven.id(), AnalysisConfiguration.defaults(), owner).ecosystem());
    }
    @Test void importsPythonFromAnAnonymousGitArchiveWithTheActualCommitReference() throws Exception {
        String sha = "a".repeat(40);
        byte[] archive = ProjectImportTests.archive(Map.of("repo-" + sha + "/requirements.txt", "requests==2.31.0"));
        var http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        http.createContext("/", exchange -> {
            byte[] body = exchange.getRequestURI().getPath().endsWith("/commits/HEAD") ? ("{\"sha\":\"" + sha + "\"}").getBytes(StandardCharsets.UTF_8) : archive;
            exchange.sendResponseHeaders(200, body.length); exchange.getResponseBody().write(body); exchange.close();
        });
        http.start();
        try {
            URI endpoint = URI.create("http://127.0.0.1:" + http.getAddress().getPort() + "/");
            var source = new IImportedProjectSource(Path.of("../fixtures"), root.resolve("git-imports"), endpoint, endpoint);
            var project = source.importGit("https://github.com/demo/python-service", UUID.randomUUID());
            assertEquals("pypi", project.ecosystem());
            assertEquals("python-service", project.name());
            assertTrue(project.sourceReference().contains("@" + sha + ";requirements:"));
            assertEquals(1, new IPythonDependencyResolver(source).resolve(project, IPythonProjectSource.defaults()).edges().size());
        } finally { http.stop(0); }
    }
    @Test void realOsvHttpUsesPyPiAndFeedsCorrelatedEvidenceAndValidatedSbom() throws Exception {
        Path folder = Files.createDirectories(root.resolve("python-demo"));
        Files.writeString(folder.resolve("requirements.txt"), "Flask==2.2.0");
        var source = new IPythonProjectSource(root);
        var project = source.validate("python-demo", IPythonProjectSource.defaults());
        var graph = new IPythonDependencyResolver(source).resolve(project, IPythonProjectSource.defaults());
        var payload = new AtomicReference<String>();
        var http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        http.createContext("/", exchange -> {
            String body;
            if (exchange.getRequestURI().getPath().equals("/querybatch")) {
                payload.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                body = "{\"results\":[{\"vulns\":[{\"id\":\"PYSEC-demo\"}]}]}";
            } else body = "{\"id\":\"PYSEC-demo\",\"aliases\":[\"CVE-2023-30861\"],\"modified\":\"2026-11-18T00:00:00Z\",\"summary\":\"Saved Python advisory\",\"affected\":[{\"package\":{\"ecosystem\":\"PyPI\",\"name\":\"Flask\"},\"ranges\":[{\"type\":\"ECOSYSTEM\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"2.2.5\"}]}]}]}";
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8); exchange.sendResponseHeaders(200, bytes.length); exchange.getResponseBody().write(bytes); exchange.close();
        });
        http.start();
        try {
            var adapter = new IOsvApiAdapter(new IExternalJsonClient(true), URI.create("http://127.0.0.1:" + http.getAddress().getPort() + "/"));
            IExploitSignalsSource signals = new IExploitSignalsSource() {
                public Map<String, com.smartsca.domain.Evidence<com.smartsca.domain.vulnerability.ClsVulnerability.Epss>> epss(Set<String> cves) { return Map.of(); }
                public Map<String, com.smartsca.domain.Evidence<Boolean>> kev(Set<String> cves) { return Map.of(); }
            };
            var snapshot = new ServicioEnrichAnalysis(adapter, signals).enrich(graph, IPythonProjectSource.defaults());
            assertEquals("PyPI", json.readTree(payload.get()).path("queries").get(0).path("package").path("ecosystem").asString());
            assertEquals("flask", json.readTree(payload.get()).path("queries").get(0).path("package").path("name").asString());
            assertEquals(1, snapshot.findings().size());
            assertEquals("CVE-2023-30861", snapshot.findings().getFirst().vulnerabilityId());
            var analysis = new ClsAnalysis(UUID.randomUUID(), project, IPythonProjectSource.defaults(), AnalysisStatus.FINALIZADO, "RESULTADOS_DISPONIBLES", Instant.now(), Instant.now(), Instant.now(), "test", List.of(), Map.of(), graph, snapshot, null, null);
            var dossier = ServicioAnalysisEvidenceBuilder.build(analysis, graph, snapshot);
            assertEquals(List.of("2.2.5"), dossier.findings().getFirst().fixedVersions());
            assertTrue(dossier.limitations().stream().anyMatch(s -> s.contains("transitivas")));
            assertTrue(PackageEcosystem.matches(graph.components().get("pkg:pypi/flask@2.2.0"), "PyPI", "Flask"));
            assertFalse(PackageEcosystem.matches(graph.components().get("pkg:pypi/flask@2.2.0"), "Maven", "flask"));
            var exporter = new ICycloneDxSbomExporter();
            var artifact = exporter.generateAndValidate(analysis, graph);
            exporter.validate(analysis, graph, artifact.content());
            assertTrue(artifact.content().contains("pkg:pypi/flask@2.2.0"));
            assertTrue(artifact.content().contains("declared dependencies only"));
            String tampered = artifact.content().replace("2.2.0", "9.9.9");
            assertThrows(IllegalArgumentException.class, () -> exporter.validate(analysis, graph, tampered));
        } finally { http.stop(0); }
    }
}
