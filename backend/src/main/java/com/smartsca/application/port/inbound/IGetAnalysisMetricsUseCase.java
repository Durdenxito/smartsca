package com.smartsca.application.port.inbound;

import com.smartsca.domain.analysis.*;
import com.smartsca.domain.component.*;
import com.smartsca.domain.vulnerability.*;
import java.time.Instant;
import java.util.*;

/** Owner-scoped, saved observations; unknown counts remain null. */
public interface IGetAnalysisMetricsUseCase {
    record Input(String projectName, String projectId, String ecosystem, String sourceReference, String analyzedReference,
                 Set<String> modules, Set<String> scopes, AnalysisStatus status, Instant createdAt, Instant finishedAt,
                 DependencyGraph graph, VulnerabilitySnapshot vulnerabilities) {}
    record FindingItem(ClsComponent component, String vulnerabilityId, String title, List<DependencyGraph.Occurrence> contexts,
                       Double cvss, String severity, List<String> fixedVersions, Set<String> cves, Boolean kev, Double epss) {}
    record Signal(String cve, Boolean kev, Double epss, Instant collectedAt) {}
    record Summary(String projectName, String projectId, String ecosystem, String sourceReference, String analyzedReference,
                   AnalysisStatus status, Instant createdAt, Instant finishedAt, Set<String> modules, Set<String> scopes,
                   Integer dependencies, Integer findings, Integer affectedComponents, Integer fixable,
                   Integer direct, Integer transitive, Map<String, Long> severity, List<Signal> signals,
                   Map<String, Long> sourceCoverage, double epssThreshold) {
        public Summary {
            modules=Collections.unmodifiableSet(new LinkedHashSet<>(new TreeSet<>(modules)));
            scopes=Collections.unmodifiableSet(new LinkedHashSet<>(new TreeSet<>(scopes)));
            signals=List.copyOf(signals);
        }
    }
    record FindingPage(List<FindingItem> items, int total, int offset, Integer nextOffset) {}
    record FindingDetail(FindingItem finding, ClsVulnerability vulnerability) {}
    record DependencyItem(ClsComponent component, List<DependencyGraph.Occurrence> contexts, Boolean affected) {}
    record DependencyPage(List<DependencyItem> items, int total, int offset, Integer nextOffset) {}
    Summary metrics(UUID id, String module, String scope, double epssThreshold);
    FindingPage findings(UUID id, String module, String scope, String severity, String cve, String component,
                         String search, Boolean fixed, Boolean kev, Double epssMin, int offset);
    FindingDetail finding(UUID id, String component, String vulnerability);
    DependencyPage dependencies(UUID id, String module, String scope, String search, Boolean direct, Boolean affected, int offset);
}
