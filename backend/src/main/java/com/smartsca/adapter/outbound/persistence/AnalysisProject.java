package com.smartsca.adapter.outbound.persistence;

import com.smartsca.domain.analysis.ClsProject;
import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import java.util.Arrays;
import java.util.Set;

/** Compatibility columns for the observed project, never a mutable catalog association. */
@Embeddable
class AnalysisProject {
    @Column(name="project_id", nullable=false, length=64) String id;
    @Column(name="project_name", nullable=false) String name;
    @Column(name="project_ecosystem", nullable=false, length=16) String ecosystem;
    @Column(name="source_reference", nullable=false, length=512) String sourceReference;
    @Column(name="analyzed_reference", nullable=false, length=128) String analyzedReference;
    @Column(name="project_modules", nullable=false, columnDefinition="text[]") String[] modules;
    @Column(name="project_profiles", nullable=false, columnDefinition="text[]") String[] profiles;
    protected AnalysisProject() {}
    AnalysisProject(ClsProject value) {
        id=value.id(); name=value.name(); ecosystem=value.ecosystem();
        sourceReference=value.sourceReference(); analyzedReference=value.analyzedReference();
        modules=value.modules().stream().sorted().toArray(String[]::new);
        profiles=value.profiles().stream().sorted().toArray(String[]::new);
    }
    ClsProject toDomain() {
        return new ClsProject(id,name,sourceReference,analyzedReference,Set.copyOf(Arrays.asList(modules)),Set.copyOf(Arrays.asList(profiles)),ecosystem);
    }
}
