package com.smartsca.domain.analysis;

import java.time.Instant;
import java.util.*;

/** Stored interpretation. Provider text remains distinct from its immutable source evidence. */
public record AnalysisInterpretation(String schemaVersion, String provider, String model, String promptVersion,
        Instant generatedAt, String inputSha256, String summary, List<String> summaryEvidenceIds,
        List<Explanation> findings, List<String> limitations, AnalysisEvidence evidence,
        Long inputTokens, Long outputTokens) {
    public AnalysisInterpretation {
        Objects.requireNonNull(evidence); Objects.requireNonNull(generatedAt);
        if (!"1.0".equals(schemaVersion) || inputSha256 == null || !inputSha256.matches("[0-9a-f]{64}")
                || model == null || model.isBlank() || summary == null || summary.isBlank() || summary.length() > 2400
                || findings == null || findings.size() > evidence.findings().size()
                || limitations == null || limitations.size() > 20) throw new IllegalArgumentException("Informe de IA inválido.");
        summaryEvidenceIds = List.copyOf(summaryEvidenceIds); findings = List.copyOf(findings); limitations = List.copyOf(limitations);
        var all = new HashSet<String>();
        evidence.observations().forEach(fact -> all.add(fact.id()));
        evidence.findings().forEach(item -> item.evidence().forEach(fact -> all.add(fact.id())));
        checkReferences(summaryEvidenceIds, all);
        var items = new HashMap<String, AnalysisEvidence.Item>();
        evidence.findings().forEach(item -> items.put(item.key(), item));
        var seen = new HashSet<String>();
        for (var finding : findings) {
            var item = items.get(finding.findingKey());
            if (item == null || !seen.add(item.key()) || finding.explanation() == null || finding.explanation().isBlank()
                    || finding.explanation().length() > 2400 || finding.actions().size() > 4)
                throw new IllegalArgumentException("Hallazgo ajeno o inválido en el informe.");
            var own = new HashSet<String>(); item.evidence().forEach(fact -> own.add(fact.id()));
            checkReferences(finding.evidenceIds(), own);
            for (var action : finding.actions()) {
                if (action.text() == null || action.text().isBlank() || action.text().length() > 1200
                        || action.fixedVersion() == null || (!action.fixedVersion().isEmpty() && !item.fixedVersions().contains(action.fixedVersion())))
                    throw new IllegalArgumentException("Corrección no respaldada por el paquete analizado.");
                checkReferences(action.evidenceIds(), own);
            }
        }
        if (seen.size() != items.size()) throw new IllegalArgumentException("El informe omitió hallazgos enviados.");
        if (limitations.stream().anyMatch(value -> value == null || value.length() > 1200)
                || inputTokens != null && inputTokens < 0 || outputTokens != null && outputTokens < 0)
            throw new IllegalArgumentException("Metadatos de IA inválidos.");
    }
    private static void checkReferences(List<String> references, Set<String> admitted) {
        if (references == null || references.isEmpty() || references.size() > 30 || !admitted.containsAll(references))
            throw new IllegalArgumentException("La explicación contiene referencias sin respaldo.");
    }
    public record Explanation(String findingKey, String explanation, List<String> evidenceIds, List<Action> actions) {
        public Explanation { evidenceIds = List.copyOf(evidenceIds); actions = List.copyOf(actions); }
    }
    public record Action(String text, String fixedVersion, List<String> evidenceIds) {
        public Action { evidenceIds = List.copyOf(evidenceIds); }
    }
}
