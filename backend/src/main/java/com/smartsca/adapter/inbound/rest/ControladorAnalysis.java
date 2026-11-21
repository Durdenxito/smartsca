package com.smartsca.adapter.inbound.rest;

import com.smartsca.application.port.inbound.IGetAnalysisUseCase;
import com.smartsca.application.port.inbound.IListAnalysesUseCase;
import com.smartsca.application.port.inbound.IStartAnalysisUseCase;
import com.smartsca.application.port.inbound.IExportAnalysisUseCase;
import com.smartsca.domain.analysis.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.net.URI;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/** HTTP catalog, asynchronous registration acknowledgement and persisted status queries. */
@RestController @RequestMapping("/api")
public class ControladorAnalysis {
    private final IStartAnalysisUseCase start;
    private final IGetAnalysisUseCase query;
    private final IListAnalysesUseCase history;
    private final IExportAnalysisUseCase exports;
    public ControladorAnalysis(IStartAnalysisUseCase start, IGetAnalysisUseCase query, IListAnalysesUseCase history, IExportAnalysisUseCase exports) {
        this.start = start; this.query = query; this.history = history; this.exports = exports;
    }

    public record Catalog(List<ClsProject> projects, AnalysisConfiguration defaults, List<String> scopes) {}
    public record StartRequest(@NotBlank @Size(max = 64) @Pattern(regexp = "[a-z0-9][a-z0-9-]{0,63}") String projectId,
                               AnalysisConfiguration configuration) {}
    public record Accepted(UUID id, AnalysisStatus status) {}

    @GetMapping("/projects") public Catalog projects() {
        return new Catalog(start.listProjects(), AnalysisConfiguration.defaults(), AnalysisConfiguration.SUPPORTED_SCOPES.stream().sorted().toList());
    }
    public record GitImportRequest(@NotBlank @Size(max = 255) String url, @Size(max = 512) String pomPath) {}
    @PostMapping(value = "/projects/import/zip", consumes = "application/zip")
    public ResponseEntity<ClsProject> importZip(@RequestParam String filename, @RequestParam(required = false) String pomPath, jakarta.servlet.http.HttpServletRequest request) throws java.io.IOException {
        // The importer acquires its admission slot before reading this bounded stream, including chunked uploads.
        try (var input = request.getInputStream()) { return ResponseEntity.status(201).body(start.importZip(input, filename, pomPath)); }
    }
    @PostMapping("/projects/import/git") public ResponseEntity<ClsProject> importGit(@Valid @RequestBody GitImportRequest request) {
        return ResponseEntity.status(201).body(start.importGit(request.url(), request.pomPath()));
    }
    @PostMapping("/analyses") public ResponseEntity<Accepted> register(@Valid @RequestBody StartRequest request) {
        UUID id = start.start(request.projectId(), request.configuration());
        return ResponseEntity.accepted().location(URI.create("/api/analyses/" + id)).body(new Accepted(id, AnalysisStatus.EN_COLA));
    }
    @GetMapping("/analyses/{id}") public ClsAnalysis get(@PathVariable UUID id) { return query.get(id); }
    @GetMapping("/analyses/{id}/status") public IGetAnalysisUseCase.Status status(@PathVariable UUID id) { return query.status(id); }
    @GetMapping("/analyses/{id}/resolution") public IGetAnalysisUseCase.Resolution resolution(@PathVariable UUID id) { return query.resolution(id); }
    @GetMapping("/analyses/{id}/interpretation") public IGetAnalysisUseCase.Interpretation interpretation(@PathVariable UUID id) { return query.interpretation(id); }
    @GetMapping("/analyses/{id}/sources") public IGetAnalysisUseCase.Sources sources(@PathVariable UUID id) { return query.sources(id); }
    @GetMapping("/analyses/{id}/inventory") public IGetAnalysisUseCase.Inventory inventory(@PathVariable UUID id) { return query.inventory(id); }
    @GetMapping("/analyses/{id}/export") public ResponseEntity<IExportAnalysisUseCase.JsonExport> export(@PathVariable UUID id) {
        var result = exports.downloadJson(id);
        return ResponseEntity.ok().header("Content-Type", "application/json")
            .header("Content-Disposition", "attachment; filename=\"smartsca-" + id + "-analysis-v" + (result.schemaVersion().equals("2.0") ? "2" : "1") + ".json\"")
            .header("X-Content-Type-Options", "nosniff").header("Cache-Control", "no-store").body(result);
    }
    @GetMapping("/analyses/{id}/sbom/status") public IExportAnalysisUseCase.SbomStatus sbomStatus(@PathVariable UUID id) { return exports.sbomStatus(id); }
    @GetMapping("/analyses/{id}/sbom") public ResponseEntity<byte[]> sbom(@PathVariable UUID id) {
        var artifact = exports.downloadSbom(id);
        return ResponseEntity.ok().header("Content-Type", "application/vnd.cyclonedx+json")
            .header("Content-Disposition", "attachment; filename=\"smartsca-" + id + "-cyclonedx-1.6.json\"")
            .header("X-Content-Type-Options", "nosniff").header("Cache-Control", "no-store")
            .body(artifact.content().getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
    @GetMapping("/analyses") public IListAnalysesUseCase.Page list(
            @RequestParam(required = false) String projectId, @RequestParam(required = false) AnalysisStatus status,
            @RequestParam(defaultValue = "0") int offset) { return history.list(projectId, status, offset); }
    @GetMapping("/analyses/{id}/components") public List<IGetAnalysisUseCase.ComponentItem> components(@PathVariable UUID id,
            @RequestParam(required = false) String search, @RequestParam(required = false) String module,
            @RequestParam(required = false) String scope, @RequestParam(required = false) Boolean direct) {
        return query.components(id, search, module, scope, direct);
    }
    @GetMapping("/analyses/{id}/graph") public com.smartsca.domain.component.DependencyGraph.Neighborhood graph(@PathVariable UUID id,
            @RequestParam String module, @RequestParam(required = false) String purl, @RequestParam(defaultValue = "0") int offset) {
        return query.graph(id, module, purl, offset);
    }
    @GetMapping("/analyses/{id}/routes") public com.smartsca.domain.component.DependencyGraph.Routes routes(@PathVariable UUID id,
            @RequestParam String purl, @RequestParam(required = false) String module, @RequestParam(defaultValue = "0") int offset) {
        return query.routes(id, purl, module, offset);
    }
}
