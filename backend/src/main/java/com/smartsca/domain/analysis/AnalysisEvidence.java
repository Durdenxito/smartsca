package com.smartsca.domain.analysis;

import java.time.Instant;
import java.util.List;

/** Bounded, public advisory fields and Maven identities; never source trees or account data. */
public record AnalysisEvidence(List<Item> findings, List<Fact> observations, int componentCount,
        int findingCount, List<String> limitations) {
    public AnalysisEvidence {
        findings = List.copyOf(findings); observations = List.copyOf(observations); limitations = List.copyOf(limitations);
    }
    public record Fact(String id, String kind, String source, Instant collectedAt, String sourceDate, String value) {}
    public record Item(String key, String componentPurl, String name, String version, List<String> contexts,
            List<Fact> evidence, List<String> fixedVersions) {
        public Item { contexts = List.copyOf(contexts); evidence = List.copyOf(evidence); fixedVersions = List.copyOf(fixedVersions); }
    }
}
