package com.smartsca.application.port.outbound;

import com.smartsca.domain.analysis.AnalysisConfiguration;
import com.smartsca.domain.analysis.ClsProject;
import java.util.List;
import java.io.InputStream;
import java.nio.file.Path;

/** Resolve authorized catalog identities rather than arbitrary user paths. */
public interface IProjectSource {
    List<ClsProject> listProjects();
    default List<ClsProject> listProjects(java.util.UUID owner) { java.util.Objects.requireNonNull(owner); return listProjects(); }
    ClsProject validate(String projectId, AnalysisConfiguration configuration);
    default AnalysisConfiguration defaultConfiguration(String id, java.util.UUID owner) {
        java.util.Objects.requireNonNull(owner);
        return AnalysisConfiguration.defaults();
    }
    default ClsProject validate(String id, AnalysisConfiguration configuration, java.util.UUID owner) {
        java.util.Objects.requireNonNull(owner); return validate(id, configuration);
    }
    void snapshot(ClsProject project, AnalysisConfiguration configuration, Path destination);
    default ClsProject importZip(InputStream input, String filename) { throw new UnsupportedOperationException("Catálogo de solo lectura."); }
    default ClsProject importGit(String url) { throw new UnsupportedOperationException("Catálogo de solo lectura."); }
    default ClsProject importZip(InputStream input, String filename, java.util.UUID owner) { throw new UnsupportedOperationException("Importación con propietario no disponible."); }
    default ClsProject importGit(String url, java.util.UUID owner) { throw new UnsupportedOperationException("Importación con propietario no disponible."); }
    default ClsProject importZip(InputStream input, String filename, String pomPath, java.util.UUID owner) {
        if (pomPath != null && !pomPath.isBlank()) throw new UnsupportedOperationException("Selección de POM no disponible.");
        return importZip(input, filename, owner);
    }
    default ClsProject importGit(String url, String pomPath, java.util.UUID owner) {
        if (pomPath != null && !pomPath.isBlank()) throw new UnsupportedOperationException("Selección de POM no disponible.");
        return importGit(url, owner);
    }
    final class PomSelectionRequiredException extends IllegalArgumentException {
        private final List<String> pomPaths;
        public PomSelectionRequiredException(List<String> pomPaths) {
            super("Se encontraron varios manifiestos. Selecciona pom.xml o requirements.txt del proyecto que quieres analizar.");
            this.pomPaths = List.copyOf(pomPaths);
        }
        public List<String> pomPaths() { return pomPaths; }
    }
    final class ImportBusyException extends IllegalStateException {
        public ImportBusyException() { super("Hay una importación en curso. Inténtalo de nuevo al terminar."); }
    }
    final class ImportStorageException extends IllegalStateException {
        public ImportStorageException() { super("No se pudo acceder al almacenamiento de proyectos importados."); }
    }
    final class ImportTooLargeException extends IllegalArgumentException {
        public ImportTooLargeException() { super("ZIP demasiado grande: máximo 10 MiB."); }
    }
}
