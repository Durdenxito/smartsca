package com.smartsca.application.port.outbound;

import com.smartsca.domain.analysis.ClsAnalysis;
import com.smartsca.domain.analysis.AnalysisStatus;
import com.smartsca.domain.analysis.AnalysisArtifact;
import com.smartsca.application.port.inbound.IListAnalysesUseCase;
import com.smartsca.application.port.inbound.IGetAnalysisUseCase;
import com.smartsca.domain.health.HealthAssessment;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/** Storage contract for immutable results, worker lifecycle and history metadata. */
public interface IAnalysisRepository {
    default Optional<com.smartsca.application.port.inbound.IGetAnalysisMetricsUseCase.Input> readMetrics(UUID id, UUID owner) {
        return get(id, owner).map(a -> new com.smartsca.application.port.inbound.IGetAnalysisMetricsUseCase.Input(
            a.project().name(), a.project().id(), a.project().ecosystem(), a.project().sourceReference(), a.project().analyzedReference(),
            a.configuration().modules(), a.configuration().scopes(), a.status(), a.createdAt(), a.finishedAt(), a.dependencyGraph(), a.vulnerabilitySnapshot()));
    }
    void save(ClsAnalysis analysis);
    void save(ClsAnalysis analysis, UUID owner);
    Optional<ClsAnalysis> get(UUID analysisId);
    Optional<ClsAnalysis> get(UUID analysisId, UUID owner);
    // In-memory adapters may reuse get; persistent adapters select only the requested columns.
    default Optional<IGetAnalysisUseCase.Status> readStatus(UUID id, UUID owner) {
        return get(id, owner).map(value -> new IGetAnalysisUseCase.Status(value.id(), value.project().name(), value.configuration(), value.status(),
            value.currentStep(), value.createdAt(), value.startedAt(), value.finishedAt(), value.diagnostics(), value.environmentVersions(),
            value.dependencyGraph() != null, value.vulnerabilitySnapshot() != null));
    }
    default Optional<IGetAnalysisUseCase.Interpretation> readInterpretation(UUID id, UUID owner) {
        return get(id, owner).map(value -> new IGetAnalysisUseCase.Interpretation(value.interpretationSnapshot(), value.diagnostics()));
    }
    default Optional<IGetAnalysisUseCase.Resolution> readResolution(UUID id, UUID owner) {
        return get(id, owner).map(value -> new IGetAnalysisUseCase.Resolution(value.project().name(), value.status(), value.configuration().scopes(), value.dependencyGraph()));
    }
    default Optional<IGetAnalysisUseCase.Sources> readSources(UUID id, UUID owner) {
        return get(id, owner).map(value -> new IGetAnalysisUseCase.Sources(value.vulnerabilitySnapshot(), value.healthAssessments()));
    }
    record InventorySnapshot(IGetAnalysisUseCase.Resolution resolution, Map<String, HealthAssessment> healthAssessments, boolean vulnerabilitiesAvailable) {}
    default Optional<InventorySnapshot> readInventory(UUID id, UUID owner) {
        return get(id, owner).map(value -> new InventorySnapshot(new IGetAnalysisUseCase.Resolution(value.project().name(), value.status(),
            value.configuration().scopes(), value.dependencyGraph()), value.healthAssessments(), value.vulnerabilitySnapshot() != null));
    }
    IListAnalysesUseCase.Page list(UUID owner, String projectId, AnalysisStatus status, int offset);
    Optional<ClsAnalysis> claimNextPending();
    void updateStep(UUID analysisId, String step);
    /** Store a running job's result; retries leave an existing terminal result unchanged. */
    default void finish(ClsAnalysis analysis) { finish(analysis, null); }
    /** Legacy artifact compatibility only; new analyses use finish(analysis) without an artifact. */
    void finish(ClsAnalysis analysis, AnalysisArtifact sbom);
    Optional<AnalysisArtifact> readSbom(UUID analysisId);
    Optional<AnalysisArtifact> readSbom(UUID analysisId, UUID owner);
    void failInterrupted();
    /** Convert stored legacy records in bounded transactions; memory adapters have no legacy storage. */
    default int reconcileStored(int batchSize) { return 0; }
}
