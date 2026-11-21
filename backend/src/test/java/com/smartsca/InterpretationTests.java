package com.smartsca;

import com.smartsca.application.service.ServicioAnalysisEvidenceBuilder;
import com.smartsca.domain.*;
import com.smartsca.domain.analysis.*;
import com.smartsca.domain.vulnerability.*;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;

class InterpretationTests {
    static AnalysisInterpretation reference(AnalysisEvidence evidence) {
        try {
            String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(JsonMapper.builder().build().writeValueAsBytes(evidence)));
            return new AnalysisInterpretation("1.0", "Referencia de prueba", "reference-only", "test-v1", Instant.parse("2026-10-30T00:00:00Z"), hash,
                "Se identificaron hallazgos en las dependencias seleccionadas.", List.of("inventory"),
                evidence.findings().stream().map(item -> new AnalysisInterpretation.Explanation(item.key(),
                    "Revisa el aviso guardado para esta versión.", List.of(item.evidence().getFirst().id()), List.of())).toList(),
                List.of("Referencia simulada: no representa un proveedor de IA real."), evidence, null, null);
        } catch (java.security.NoSuchAlgorithmException impossible) { throw new AssertionError(impossible); }
    }
    private ClsAnalysis analysis() {
        return new ClsAnalysis(UUID.randomUUID(), new ClsProject("reference", "Reference", "private:do-not-send", "reference", Set.of("."), Set.of()),
            AnalysisConfiguration.defaults(), AnalysisStatus.EN_EJECUCION, "TEST", Instant.EPOCH, Instant.EPOCH, null, "test", List.of(), Map.of(), null, null, null, null);
    }
    private VulnerabilitySnapshot snapshot() {
        var evidence = Evidence.available("https://reference.test/osv", Instant.EPOCH, null, List.of("GHSA-reference"));
        return new VulnerabilitySnapshot(List.of(new Finding(VulnerabilityEnrichmentTests.A.purl(), "GHSA-reference")), List.of(),
            Map.of(VulnerabilityEnrichmentTests.A.purl(), evidence));
    }
    @Test void absentSignalsAndHealthDoNotBlockPreparingAnEvidenceBasedReport() {
        var before = Instant.now();
        var dossier = ServicioAnalysisEvidenceBuilder.build(analysis(), VulnerabilityEnrichmentTests.graph(), snapshot());
        var report = reference(dossier);
        assertEquals(1, report.findings().size());
        assertFalse(dossier.observations().getFirst().collectedAt().isBefore(before), "The dossier was prepared after registration, not at createdAt");
        assertEquals(dossier.observations().getFirst().collectedAt(), dossier.findings().getFirst().evidence().getFirst().collectedAt());
        String text = JsonMapper.builder().build().writeValueAsString(dossier);
        assertFalse(text.contains("private:do-not-send")); assertFalse(text.contains("healthAssessments"));
        assertEquals(dossier, JsonMapper.builder().build().readValue(JsonMapper.builder().build().writeValueAsString(report), AnalysisInterpretation.class).evidence());
        var findings = dossier.findings();
        assertThrows(UnsupportedOperationException.class, findings::clear);
    }
    @Test void capsInferenceScopeButKeepsAnExplicitTotalAndAllSourceFindings() {
        var findings = new ArrayList<Finding>();
        for (int i = 0; i < 55; i++) findings.add(new Finding(VulnerabilityEnrichmentTests.A.purl(), "GHSA-" + i));
        var source = new VulnerabilitySnapshot(findings, List.of(), snapshot().componentQueries());
        var dossier = ServicioAnalysisEvidenceBuilder.build(analysis(), VulnerabilityEnrichmentTests.graph(), source);
        assertEquals(55, dossier.findingCount()); assertEquals(40, dossier.findings().size()); assertEquals(55, source.findings().size());
        assertTrue(dossier.limitations().stream().anyMatch(value -> value.contains("15 restantes")));
    }
    @Test void rejectsFabricatedCitationsVersionsOmissionsAndCrossFindingClaims() {
        var dossier = ServicioAnalysisEvidenceBuilder.build(analysis(), VulnerabilityEnrichmentTests.graph(), snapshot());
        var valid = reference(dossier); var item = dossier.findings().getFirst();
        var citations = valid.summaryEvidenceIds();
        var explanations = valid.findings();
        var invented = List.of("invented");
        List<AnalysisInterpretation.Explanation> omitted = List.of();
        var wrongCitation = List.of(new AnalysisInterpretation.Explanation(item.key(), "Claim", List.of("inventory"), List.of()));
        var ownCitation = List.of(item.evidence().getFirst().id());
        var wrongVersion = List.of(new AnalysisInterpretation.Explanation(item.key(), "Claim", ownCitation,
            List.of(new AnalysisInterpretation.Action("Actualiza", "99.9.9", ownCitation))));
        assertThrows(IllegalArgumentException.class, () -> replace(valid, invented, explanations));
        assertThrows(IllegalArgumentException.class, () -> replace(valid, citations, omitted));
        assertThrows(IllegalArgumentException.class, () -> replace(valid, citations, wrongCitation));
        assertThrows(IllegalArgumentException.class, () -> replace(valid, citations, wrongVersion));
    }
    private AnalysisInterpretation replace(AnalysisInterpretation report, List<String> citations, List<AnalysisInterpretation.Explanation> findings) {
        return new AnalysisInterpretation(report.schemaVersion(), report.provider(), report.model(), report.promptVersion(), report.generatedAt(), report.inputSha256(),
            report.summary(), citations, findings, report.limitations(), report.evidence(), null, null);
    }
    @Test void unconfiguredProviderDoesNotFabricateAnInterpretation() {
        var dossier = ServicioAnalysisEvidenceBuilder.build(analysis(), VulnerabilityEnrichmentTests.graph(), snapshot());
        var interpreter = new com.smartsca.adapter.outbound.ai.IUnconfiguredAnalysisInterpreter();
        assertThrows(IllegalStateException.class, () -> interpreter.interpret(dossier));
    }
}
