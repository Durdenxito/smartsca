package com.smartsca.adapter.outbound.python;

import com.smartsca.application.port.outbound.*;
import com.smartsca.domain.analysis.*;
import com.smartsca.domain.component.*;
import java.nio.file.*;
import java.util.*;

public final class IPythonDependencyResolver implements IDependencyResolver {
    public static final String LIMITATION = "Python: inventario de versiones declaradas en requirements.txt; no se resuelven ni se infieren dependencias transitivas, compatibilidad o instalación del proyecto.";
    private final IProjectSource source;
    public IPythonDependencyResolver(IProjectSource source) { this.source = source; }
    @Override public DependencyGraph resolve(ClsProject project, AnalysisConfiguration configuration) {
        if (configuration.environmentId().equals(IPipDependencyResolver.ENVIRONMENT))
            return new IPipDependencyResolver(source).resolve(project, configuration);
        if (!project.ecosystem().equals("pypi")) throw new IllegalArgumentException("Resolver Python requiere proyecto PyPI.");
        Path temporary = null;
        try {
            temporary = com.smartsca.adapter.outbound.PrivateWorkspace.create();
            source.snapshot(project, configuration, temporary);
            var pins = PinnedRequirements.parse(Files.readAllBytes(temporary.resolve(PinnedRequirements.FILE_NAME)));
            String root = "pkg:generic/smartsca-python-project@" + project.analyzedReference().substring("requirements-sha256:".length());
            var components = new TreeMap<String, ClsComponent>();
            components.put(root, new ClsComponent(root, "generic", project.name(), project.analyzedReference().substring("requirements-sha256:".length()), Map.of("inventoryMethod", "requirements-pinned-v1", "limitations", LIMITATION)));
            var edges = new HashSet<DependencyEdge>();
            pins.forEach((name, version) -> {
                String purl = "pkg:pypi/" + name + "@" + version;
                components.put(purl, new ClsComponent(purl, "pypi", name, version, Map.of("inventoryMethod", "requirements-pinned-v1", "relationship", "declared", "manifest", PinnedRequirements.FILE_NAME)));
                edges.add(new DependencyEdge(root, purl, new DependencyContext(".", "runtime", "runtime")));
            });
            return new DependencyGraph(Map.of(".", root), components, edges);
        } catch (java.io.IOException error) { throw new IllegalArgumentException("No se pudo leer la instantánea Python."); }
        finally {
            if (temporary != null) try { Files.deleteIfExists(temporary.resolve(PinnedRequirements.FILE_NAME)); Files.deleteIfExists(temporary); }
            catch (java.io.IOException error) { System.getLogger(IPythonDependencyResolver.class.getName()).log(System.Logger.Level.WARNING, "No se completó la limpieza del espacio temporal Python.", error); }
        }
    }
}
