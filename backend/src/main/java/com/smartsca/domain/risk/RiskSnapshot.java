package com.smartsca.domain.risk;
import java.time.Instant;
import java.util.List;
import java.util.Map;
/** Read-only compatibility with historical priority snapshots. New analyses do not produce these. */
public record RiskSnapshot(Definition policy, Instant evaluatedAt, List<RiskAssessment> assessments) {
    public RiskSnapshot { assessments = List.copyOf(assessments); }
    public record Definition(String version, Map<String, Double> weights, Map<String, Double> thresholds,
            String formula, List<String> missingEvidenceRules, List<String> tieBreakRules, String cvssSelection, String calculator) {
        public Definition {
            weights = Map.copyOf(weights); thresholds = Map.copyOf(thresholds);
            missingEvidenceRules = List.copyOf(missingEvidenceRules); tieBreakRules = List.copyOf(tieBreakRules);
        }
    }
}
