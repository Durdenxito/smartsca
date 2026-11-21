package com.smartsca.application.port.outbound;
import com.smartsca.domain.analysis.*;
import com.smartsca.domain.component.DependencyGraph;
public interface IDependencyResolver {
    DependencyGraph resolve(ClsProject project, AnalysisConfiguration configuration);
}
