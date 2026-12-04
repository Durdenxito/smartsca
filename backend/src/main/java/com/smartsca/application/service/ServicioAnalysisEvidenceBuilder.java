package com.smartsca.application.service;

import com.smartsca.domain.Evidence;
import com.smartsca.domain.EvidenceStatus;
import com.smartsca.domain.analysis.*;
import com.smartsca.domain.component.DependencyGraph;
import com.smartsca.domain.vulnerability.*;
import java.util.*;

/** Deterministic selection with an explicit scope when the inference budget is exceeded. */
public final class ServicioAnalysisEvidenceBuilder {
    public static final int MAX_FINDINGS = 40;
    private ServicioAnalysisEvidenceBuilder() {}
    public static String key(Finding finding) { return finding.componentPurl() + "|" + finding.vulnerabilityId(); }
    public static AnalysisEvidence build(ClsAnalysis analysis, DependencyGraph graph, VulnerabilitySnapshot snapshot) {
        var selected = graph.componentsInScopes(analysis.configuration().scopes());
        var admitted = new HashSet<String>(); selected.forEach(component -> admitted.add(component.purl()));
        var originals = new TreeMap<String, Finding>();
        snapshot.findings().stream().filter(finding -> admitted.contains(finding.componentPurl())).forEach(finding -> originals.put(key(finding), finding));
        var preparedAt = java.time.Instant.now();
        var observations = List.of(new AnalysisEvidence.Fact("inventory", "INVENTORY", "Instantánea de dependencias guardada", preparedAt, null,
            selected.size() + " componentes en los scopes seleccionados; " + originals.size() + " hallazgos identificados. El inventario no prueba ausencia de vulnerabilidades."));
        var limits = new ArrayList<String>();
        if (analysis.project().ecosystem().equals("pypi")) limits.add(analysis.configuration().resolvesPythonDependencies()
            ? "Python: resolución directa y transitiva de wheels para Python 3.12/Linux; no verifica instalación, ejecución ni compatibilidad funcional del proyecto."
            : "Python: versiones declaradas en requirements.txt, sin resolver transitivas ni verificar instalación/compatibilidad.");
        limits.add("Alcanzabilidad y exposición real no analizadas; compatibilidad de las actualizaciones no validada.");
        long errors = snapshot.componentQueries().values().stream().filter(value -> value.status() != EvidenceStatus.DISPONIBLE).count();
        if (errors > 0) limits.add("No se obtuvieron respuestas OSV utilizables para " + errors + " consultas; los hallazgos identificados no representan necesariamente todas las vulnerabilidades.");
        if (originals.size() > MAX_FINDINGS) limits.add("La explicación comprende los primeros " + MAX_FINDINGS + " hallazgos por identidad de componente/aviso; los " + (originals.size() - MAX_FINDINGS) + " restantes siguen consultables en la lista de vulnerabilidades.");
        var vulnerabilities = new HashMap<String, ClsVulnerability>(); snapshot.vulnerabilities().forEach(value -> vulnerabilities.put(value.id(), value));
        var contexts = graph.contextsByComponent();
        var items = new ArrayList<AnalysisEvidence.Item>();
        int index = 0;
        for (var finding : originals.values().stream().limit(MAX_FINDINGS).toList()) {
            var component = graph.components().get(finding.componentPurl());
            var vulnerability = vulnerabilities.get(finding.vulnerabilityId());
            var facts = new ArrayList<AnalysisEvidence.Fact>();
            String prefix = "f" + (++index) + "-";
            facts.add(new AnalysisEvidence.Fact(prefix + "identity", "IDENTIFIED", "Instantánea de dependencias y correlación OSV guardadas", preparedAt, null,
                component.name() + " @ " + component.version() + "; aviso identificado: " + finding.vulnerabilityId()));
            var fixes = new TreeSet<String>();
            if (vulnerability != null) {
                if (vulnerability.advisories().size() > 4) limits.add("Se limitaron los detalles del hallazgo " + finding.vulnerabilityId() + " a cuatro avisos; los originales permanecen guardados.");
                int a = 0;
                for (var entry : new TreeMap<>(vulnerability.advisories()).entrySet().stream().limit(4).toList()) {
                    var evidence = entry.getValue(); String id = prefix + "a" + (++a);
                    if (!available(evidence)) { limits.add("No se obtuvo el detalle del aviso " + entry.getKey() + "."); continue; }
                    var advisory = evidence.value();
                    facts.add(fact(id, "ADVISORY", evidence, excerpt(advisory.summary(), 300) + "\n" + excerpt(advisory.description(), 1200)));
                    if (advisory.description().length() > 1200 || advisory.summary().length() > 300)
                        limits.add("El texto del aviso " + entry.getKey() + " se envió abreviado; el original permanece guardado.");
                    var affected = advisory.affected().stream().filter(value -> com.smartsca.domain.component.PackageEcosystem.matches(component, value.ecosystem(), value.name())).toList();
                    var cvss = affected.stream().map(ClsAdvisory.AffectedPackage::cvss).toList();
                    boolean hasSpecific = cvss.stream().anyMatch(value -> value.status() == EvidenceStatus.DISPONIBLE || value.status() == EvidenceStatus.ERROR);
                    var candidates = hasSpecific ? cvss : List.of(advisory.cvss());
                    int n = 0;
                    for (var scores : candidates) if (available(scores)) for (var score : scores.value()) {
                        if (++n > 8) { limits.add("Se limitaron los vectores CVSS del aviso " + entry.getKey() + "."); break; }
                        try { facts.add(fact(id + "-cvss" + n, "CVSS", scores, "CVSS " + score.version() + "; base " + CvssBase.score(score) + "/10; vector " + score.vector() + "; procedencia " + score.source())); }
                        catch (IllegalArgumentException invalid) { limits.add("El aviso " + entry.getKey() + " contiene un vector CVSS inválido o no soportado."); }
                    }
                    var published = new TreeSet<String>();
                    for (var value : affected) published.addAll(value.fixedVersions());
                    fixes.addAll(published);
                    if (!published.isEmpty()) facts.add(fact(id + "-fixed", "FIXED_VERSIONS", evidence, "Correcciones publicadas para " + component.name() + ": " + String.join(", ", published)));
                }
                addSignals(prefix, vulnerability.epssByCve(), "EPSS", facts, limits);
                addSignals(prefix, vulnerability.kevByCve(), "KEV", facts, limits);
            }
            var occurrences = contexts.getOrDefault(component.purl(), Set.of()).stream()
                .filter(value -> analysis.configuration().scopes().contains(value.scope()))
                .map(value -> value.module() + ": " + value.scope() + (value.direct() ? ", directa" : ", transitiva")).sorted().distinct().toList();
            items.add(new AnalysisEvidence.Item(key(finding), component.purl(), component.name(), component.version(), occurrences, facts, List.copyOf(fixes)));
        }
        return new AnalysisEvidence(items, observations, selected.size(), originals.size(), limits.stream().distinct().toList());
    }
    private static String excerpt(String text, int max) { return text == null ? "" : text.substring(0, Math.min(text.length(), max)); }
    private static boolean available(Evidence<?> evidence) { return evidence != null && evidence.status() == EvidenceStatus.DISPONIBLE && evidence.value() != null; }
    private static AnalysisEvidence.Fact fact(String id, String kind, Evidence<?> evidence, String text) {
        return new AnalysisEvidence.Fact(id, kind, evidence.source(), evidence.collectedAt(), evidence.sourceDate(), text);
    }
    private static <T> void addSignals(String prefix, Evidence<Map<String, Evidence<T>>> outer, String kind,
            List<AnalysisEvidence.Fact> facts, List<String> limits) {
        if (!available(outer)) { limits.add(kind + ": señal ausente o no aplicable; no equivale a un valor cero ni a ausencia de explotación."); return; }
        int n = 0;
        for (var entry : new TreeMap<>(outer.value()).entrySet()) {
            if (++n > 12) { limits.add("Se limitaron las señales " + kind + " por hallazgo a doce CVE."); break; }
            var evidence = entry.getValue();
            if (!available(evidence)) { limits.add(kind + " no disponible para " + entry.getKey() + "."); continue; }
            String text = evidence.value() instanceof ClsVulnerability.Epss epss
                ? entry.getKey() + ": probabilidad " + epss.probability() + ", percentil " + epss.percentile() + "; escala 0–1."
                : entry.getKey() + ": " + (Boolean.TRUE.equals(evidence.value()) ? "incluido en catálogo KEV" : "ausente del catálogo KEV consultado; no demuestra ausencia de explotación");
            facts.add(fact(prefix + kind.toLowerCase(Locale.ROOT) + n, kind, evidence, text));
        }
    }
}
