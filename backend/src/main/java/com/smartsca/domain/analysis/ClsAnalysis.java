package com.smartsca.domain.analysis;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.Map;
import com.smartsca.domain.component.DependencyGraph;

/** Immutable snapshot of a registered request; execution fields remain absent while queued. */
public record ClsAnalysis(UUID id, ClsProject project, AnalysisConfiguration configuration, AnalysisStatus status,
                       String currentStep, Instant createdAt, Instant startedAt, Instant finishedAt,
                       String engineVersion, List<String> diagnostics, Map<String, String> environmentVersions,
                       DependencyGraph dependencyGraph, com.smartsca.domain.vulnerability.VulnerabilitySnapshot vulnerabilitySnapshot,
                       Map<String, com.smartsca.domain.health.HealthAssessment> healthAssessments,
                       com.smartsca.domain.risk.RiskSnapshot riskSnapshot, AnalysisInterpretation interpretationSnapshot) {
    /** Historical snapshots have no generated interpretation. */
    public ClsAnalysis(UUID id, ClsProject project, AnalysisConfiguration configuration, AnalysisStatus status,
            String currentStep, Instant createdAt, Instant startedAt, Instant finishedAt, String engineVersion,
            List<String> diagnostics, Map<String, String> environmentVersions, DependencyGraph dependencyGraph,
            com.smartsca.domain.vulnerability.VulnerabilitySnapshot vulnerabilitySnapshot,
            Map<String, com.smartsca.domain.health.HealthAssessment> healthAssessments,
            com.smartsca.domain.risk.RiskSnapshot riskSnapshot) {
        this(id, project, configuration, status, currentStep, createdAt, startedAt, finishedAt, engineVersion,
            diagnostics, environmentVersions, dependencyGraph, vulnerabilitySnapshot, healthAssessments, riskSnapshot, null);
    }
    public ClsAnalysis {
        Objects.requireNonNull(id);
        Objects.requireNonNull(project);
        Objects.requireNonNull(configuration);
        Objects.requireNonNull(status);
        Objects.requireNonNull(currentStep);
        Objects.requireNonNull(createdAt);
        Objects.requireNonNull(engineVersion);
        diagnostics = List.copyOf(diagnostics);
        environmentVersions = Map.copyOf(environmentVersions);
        healthAssessments = healthAssessments == null ? null : Map.copyOf(healthAssessments);
    }
    public ClsAnalysis withInterpretation(AnalysisInterpretation interpretation) {
        return new ClsAnalysis(id, project, configuration, status, currentStep, createdAt, startedAt, finishedAt,
            engineVersion, diagnostics, environmentVersions, dependencyGraph, vulnerabilitySnapshot, healthAssessments, riskSnapshot, interpretation);
    }
    public ClsAnalysis finished(AnalysisStatus state, String step, List<String> messages,
                             Map<String, String> versions, DependencyGraph graph,
                             com.smartsca.domain.vulnerability.VulnerabilitySnapshot vulnerabilities,
                             Map<String, com.smartsca.domain.health.HealthAssessment> health,
                             com.smartsca.domain.risk.RiskSnapshot risk) {
        return new ClsAnalysis(id, project, configuration, state, step, createdAt, startedAt, Instant.now(),
            engineVersion, messages, versions, graph, vulnerabilities, health, risk);
    }
}
