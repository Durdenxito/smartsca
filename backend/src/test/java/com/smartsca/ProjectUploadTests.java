package com.smartsca;

import com.smartsca.adapter.inbound.rest.*;
import com.smartsca.adapter.outbound.maven.IImportedProjectSource;
import com.smartsca.application.service.ServicioStartAnalysis;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.zip.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

@org.junit.jupiter.api.Tag("integration")
class ProjectUploadTests {
    @TempDir Path root;
    private MockMvc server() {
        var source = new IImportedProjectSource(Path.of("../fixtures"), root.resolve("imports"));
        return MockMvcBuilders.standaloneSetup(new ControladorAnalysis(new ServicioStartAnalysis(source, null, "test", java.util.UUID::randomUUID), null, null, null))
            .setControllerAdvice(new ControladorApiErrors()).build();
    }
    private int upload(MockMvc server, byte[] bytes, boolean unknownLength) throws Exception {
        if (!unknownLength) return server.perform(post("/api/projects/import/zip").param("filename", "project.zip")
            .contentType("application/zip").content(bytes)).andReturn().getResponse().getStatus();
        return server.perform(context -> {
            var request = new MockHttpServletRequest(context, "POST", "/api/projects/import/zip") {
                @Override public long getContentLengthLong() { return -1; }
                @Override public int getContentLength() { return -1; }
            };
            request.setContentType("application/zip");
            request.addParameter("filename", "project.zip");
            request.setContent(bytes);
            return request;
        }).andReturn().getResponse().getStatus();
    }
    @Test void rejectsOversizedStreamsWithAndWithoutContentLengthAndRecovers() throws Exception {
        var server = server();
        var oversized = new byte[10 * 1024 * 1024 + 1];
        assertEquals(413, upload(server, oversized, false));
        assertEquals(413, upload(server, oversized, true));
        assertEquals(400, upload(server, new byte[0], true));
        assertEquals(201, upload(server, ProjectImportTests.archive(java.util.Map.of("pom.xml", ProjectImportTests.POM)), true));
        assertEquals(400, server.perform(post("/api/projects/import/zip").contentType("application/zip").content(new byte[] {1}))
            .andReturn().getResponse().getStatus());
    }
    @Test void acceptsTheFullTenMiBLimitWithoutMultipartBuffering() throws Exception {
        int size = 10 * 1024 * 1024;
        int overhead = paddedArchive(0).length;
        byte[] archive = paddedArchive(size - overhead);
        assertEquals(size, archive.length);
        assertEquals(201, upload(server(), archive, true));
    }
    @Test void unsupportedUploadTypesReturn415WithPublicProblemDetail() throws Exception {
        var server = server();
        for (String type : java.util.List.of("multipart/form-data; boundary=obsolete", "application/octet-stream")) {
            var response = server.perform(post("/api/projects/import/zip").param("filename", "project.zip")
                .contentType(type).content(new byte[] {1})).andReturn().getResponse();
            assertEquals(415, response.getStatus());
            assertTrue(response.getContentType().startsWith("application/problem+json"));
            assertTrue(response.getContentAsString(StandardCharsets.UTF_8).contains("Tipo de contenido no admitido"));
        }
    }
    @Test void returnsRelativePomChoicesAndImportsOnlyAnExplicitDetectedRoot() throws Exception {
        var server = server();
        byte[] bytes = ProjectImportTests.archive(java.util.Map.of("repo/backend/pom.xml", ProjectImportTests.POM,
            "repo/examples/pom.xml", ProjectImportTests.POM));
        var discovery = server.perform(post("/api/projects/import/zip").param("filename", "repo.zip")
            .contentType("application/zip").content(bytes)).andReturn().getResponse();
        assertEquals(409, discovery.getStatus());
        var body = tools.jackson.databind.json.JsonMapper.builder().build().readTree(discovery.getContentAsString(StandardCharsets.UTF_8));
        assertEquals("repo/backend/pom.xml", body.path("pomPaths").get(0).asString());
        assertEquals("repo/examples/pom.xml", body.path("pomPaths").get(1).asString());
        assertEquals(400, server.perform(post("/api/projects/import/zip").param("filename", "repo.zip").param("pomPath", "../pom.xml")
            .contentType("application/zip").content(bytes)).andReturn().getResponse().getStatus());
        var imported = server.perform(post("/api/projects/import/zip").param("filename", "repo.zip").param("pomPath", "repo/backend/pom.xml")
            .contentType("application/zip").content(bytes)).andReturn().getResponse();
        assertEquals(201, imported.getStatus());
        assertTrue(imported.getContentAsString(StandardCharsets.UTF_8).contains(";pom:repo/backend/pom.xml"));
    }
    private static byte[] paddedArchive(int padding) throws Exception {
        var bytes = new ByteArrayOutputStream();
        try (var zip = new ZipOutputStream(bytes, StandardCharsets.UTF_8)) {
            zip.putNextEntry(new ZipEntry("pom.xml"));
            zip.write(ProjectImportTests.POM.getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
            byte[] content = new byte[padding];
            var crc = new CRC32(); crc.update(content);
            var entry = new ZipEntry("padding.bin");
            entry.setMethod(ZipEntry.STORED); entry.setSize(padding); entry.setCrc(crc.getValue());
            zip.putNextEntry(entry); zip.write(content); zip.closeEntry();
        }
        return bytes.toByteArray();
    }
}
