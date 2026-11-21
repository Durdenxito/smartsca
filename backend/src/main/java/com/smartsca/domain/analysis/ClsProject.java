package com.smartsca.domain.analysis;

/** A catalog identity and the reference recorded when a request is created. */
public record ClsProject(String id, String name, String sourceReference, String analyzedReference,
                      java.util.Set<String> modules, java.util.Set<String> profiles, String ecosystem) {
    private static final String MAVEN = "maven";
    public ClsProject(String id, String name, String sourceReference, String analyzedReference,
                   java.util.Set<String> modules, java.util.Set<String> profiles) {
        this(id, name, sourceReference, analyzedReference, modules, profiles, MAVEN);
    }
    public ClsProject {
        ecosystem = ecosystem == null ? MAVEN : ecosystem;
        if (!java.util.Set.of(MAVEN, "pypi").contains(ecosystem)) throw new IllegalArgumentException("Ecosistema no admitido.");
        modules = java.util.Set.copyOf(modules);
        profiles = java.util.Set.copyOf(profiles);
    }
}
