package com.smartsca.adapter.outbound.persistence;

import com.smartsca.domain.analysis.AnalysisConfiguration;
import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import java.util.Arrays;
import java.util.Set;

@Embeddable
class AnalysisSelection {
    @Column(nullable=false, columnDefinition="text[]") String[] modules;
    @Column(nullable=false, columnDefinition="text[]") String[] profiles;
    @Column(nullable=false, columnDefinition="text[]") String[] scopes;
    @Column(name="environment_id", nullable=false, length=64) String environmentId;
    @Column(name="declared_deployment", length=500) String declaredDeployment;
    protected AnalysisSelection() {}
    AnalysisSelection(AnalysisConfiguration value) {
        modules=value.modules().stream().sorted().toArray(String[]::new);
        profiles=value.profiles().stream().sorted().toArray(String[]::new);
        scopes=value.scopes().stream().sorted().toArray(String[]::new);
        environmentId=value.environmentId(); declaredDeployment=value.declaredDeployment();
    }
    AnalysisConfiguration toDomain() {
        return new AnalysisConfiguration(Set.copyOf(Arrays.asList(modules)),Set.copyOf(Arrays.asList(profiles)),
            Set.copyOf(Arrays.asList(scopes)),environmentId,declaredDeployment);
    }
}
