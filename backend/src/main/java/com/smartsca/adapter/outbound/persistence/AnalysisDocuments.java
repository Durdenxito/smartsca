package com.smartsca.adapter.outbound.persistence;

import com.smartsca.domain.analysis.ClsAnalysis;
import com.smartsca.domain.analysis.AnalysisInterpretation;
import com.smartsca.domain.component.DependencyGraph;
import com.smartsca.domain.health.HealthAssessment;
import com.smartsca.domain.risk.RiskSnapshot;
import com.smartsca.domain.vulnerability.VulnerabilitySnapshot;
import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import java.util.Map;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** Original documents remain available for audited compatibility and fallback. */
@Embeddable
class AnalysisDocuments {
    @JdbcTypeCode(SqlTypes.JSON) @Column(name="dependency_graph", columnDefinition="jsonb") DependencyGraph graph;
    @JdbcTypeCode(SqlTypes.JSON) @Column(name="vulnerability_snapshot", columnDefinition="jsonb") VulnerabilitySnapshot vulnerabilities;
    @JdbcTypeCode(SqlTypes.JSON) @Column(name="health_assessments", columnDefinition="jsonb") Map<String,HealthAssessment> health;
    @JdbcTypeCode(SqlTypes.JSON) @Column(name="risk_snapshot", columnDefinition="jsonb") RiskSnapshot risk;
    @JdbcTypeCode(SqlTypes.JSON) @Column(name="interpretation_snapshot", columnDefinition="jsonb") AnalysisInterpretation interpretation;
    protected AnalysisDocuments() {}
    AnalysisDocuments(ClsAnalysis value) {
        graph=value.dependencyGraph(); vulnerabilities=value.vulnerabilitySnapshot(); health=value.healthAssessments();
        risk=value.riskSnapshot(); interpretation=value.interpretationSnapshot();
    }
}
