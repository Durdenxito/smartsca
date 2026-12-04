package com.smartsca.adapter.outbound.python;

import com.smartsca.application.port.outbound.IProjectSource;
import com.smartsca.domain.analysis.*;
import java.nio.file.*;
import java.util.*;

/** Only the analyzed manifest is snapshotted; other Python files are never executed or imported. */
public final class IPythonProjectSource implements IProjectSource {
    private final Path root;
    public IPythonProjectSource(Path root) { this.root = root.toAbsolutePath().normalize(); }
    public static AnalysisConfiguration defaults() { return new AnalysisConfiguration(Set.of("."), Set.of(), Set.of("runtime"), "python-declared-v1", null); }
    @Override public AnalysisConfiguration defaultConfiguration(String id, java.util.UUID owner) { Objects.requireNonNull(owner); return defaults(); }
    public boolean contains(String id) {
        return id != null && id.matches("[a-z0-9][a-z0-9-]{0,63}")
            && Files.isRegularFile(root.resolve(id).resolve(PinnedRequirements.FILE_NAME), LinkOption.NOFOLLOW_LINKS);
    }
    @Override public List<ClsProject> listProjects() {
        try (var paths = Files.list(root)) { return paths.map(p -> p.getFileName().toString()).filter(this::contains).sorted().map(id -> validate(id, defaults())).toList(); }
        catch (java.io.IOException error) { throw new IllegalArgumentException("Catálogo Python no disponible."); }
    }
    public byte[] manifest(String id) {
        if (!contains(id) || Files.isSymbolicLink(root) || Files.isSymbolicLink(root.resolve(id))) throw new IllegalArgumentException("Proyecto Python no disponible.");
        try (var input = Files.newInputStream(root.resolve(id).resolve(PinnedRequirements.FILE_NAME), LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(PinnedRequirements.MAX_BYTES + 1);
            PinnedRequirements.parse(bytes);
            return bytes;
        } catch (java.io.IOException error) { throw new IllegalArgumentException("No se pudo leer requirements.txt."); }
    }
    public static String fingerprint(byte[] bytes) {
        try { return "requirements-sha256:" + HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch (java.security.NoSuchAlgorithmException error) { throw new IllegalStateException(error); }
    }
    @Override public ClsProject validate(String id, AnalysisConfiguration configuration) {
        if (!configuration.modules().equals(Set.of(".")) || !configuration.profiles().isEmpty()
            || !configuration.scopes().equals(Set.of("runtime")) || !Set.of("python-declared-v1", IPipDependencyResolver.ENVIRONMENT).contains(configuration.environmentId()))
            throw new IllegalArgumentException("Python requiere módulo raíz y alcance runtime, sin perfiles, en un entorno Python admitido.");
        return new ClsProject(id, "Python · " + id, "catalog:" + id, fingerprint(manifest(id)), Set.of("."), Set.of(), "pypi");
    }
    @Override public void snapshot(ClsProject expected, AnalysisConfiguration configuration, Path destination) {
        validate(expected.id(), configuration);
        byte[] bytes = manifest(expected.id());
        if (!fingerprint(bytes).equals(expected.analyzedReference())) throw new IllegalArgumentException("requirements.txt cambió desde el registro. Inicia otro análisis.");
        try { Files.write(destination.resolve(PinnedRequirements.FILE_NAME), bytes, StandardOpenOption.CREATE_NEW); }
        catch (java.io.IOException error) { throw new IllegalArgumentException("No se pudo preparar la instantánea Python."); }
    }
}
