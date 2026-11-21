package com.smartsca.application.service;

import com.smartsca.application.port.outbound.IDependencyResolver;
import com.smartsca.domain.analysis.*;
import com.smartsca.domain.component.DependencyGraph;
import java.util.Map;

/** Strategy selection lives outside the worker; unsupported ecosystems fail explicitly. */
public final class ServicioSelectingDependencyResolver implements IDependencyResolver {
    private final Map<String, IDependencyResolver> strategies;
    public ServicioSelectingDependencyResolver(Map<String, IDependencyResolver> strategies) { this.strategies = Map.copyOf(strategies); }
    @Override public DependencyGraph resolve(ClsProject project, AnalysisConfiguration configuration) {
        var strategy = strategies.get(project.ecosystem());
        if (strategy == null) throw new IllegalArgumentException("No hay resolver para el ecosistema del proyecto.");
        return strategy.resolve(project, configuration);
    }
}
