package com.smartsca.application.port.outbound;

import com.smartsca.domain.analysis.ClsAnalysis;
import com.smartsca.domain.analysis.AnalysisArtifact;
import com.smartsca.domain.component.DependencyGraph;

/** Generate and validate from the resolved snapshot, without resolving Maven again. */
public interface ISbomExporter {
    AnalysisArtifact generateAndValidate(ClsAnalysis analysis, DependencyGraph graph);
}
