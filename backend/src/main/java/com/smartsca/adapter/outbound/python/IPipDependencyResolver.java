package com.smartsca.adapter.outbound.python;

import com.smartsca.application.port.outbound.*;
import com.smartsca.domain.analysis.*;
import com.smartsca.domain.component.*;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Only a validated manifest is mounted. Pip reads wheel metadata without installing project code. */
public final class IPipDependencyResolver implements IDependencyResolver {
    public static final String ENVIRONMENT = AnalysisConfiguration.PYTHON_WHEELS;
    public static final String IMAGE = "smartsca-python:3.12-pip26.3";
    private static final String DOCKER = "docker";
    private static final String LOG_OPTION = "--log-opt";
    private static final String EDGES = "edges";
    private static final Pattern NAME = Pattern.compile("[a-z0-9]++(?:-[a-z0-9]++)*+");
    private static final Pattern VERSION = Pattern.compile("[a-zA-Z0-9.!+_-]{1,128}");
    private final IProjectSource source;

    public IPipDependencyResolver(IProjectSource source) { this.source = source; }

    @Override public DependencyGraph resolve(ClsProject project, AnalysisConfiguration configuration) {
        if (!project.ecosystem().equals("pypi") || !configuration.environmentId().equals(ENVIRONMENT))
            throw new IllegalArgumentException("Entorno de resolución Python no admitido.");
        String name = "smartsca-python-" + UUID.randomUUID();
        Path temporary = null;
        try {
            temporary = com.smartsca.adapter.outbound.PrivateWorkspace.create();
            Path input = Files.createDirectory(temporary.resolve("input"));
            source.snapshot(project, configuration, input);
            Path manifest = input.resolve(PinnedRequirements.FILE_NAME);
            var pins = PinnedRequirements.parse(Files.readAllBytes(manifest));
            // The host parent stays owner-only; the mounted child must be readable by the sandbox's different UID.
            if (Files.getFileStore(input).supportsFileAttributeView("posix")) {
                Files.setPosixFilePermissions(input, java.nio.file.attribute.PosixFilePermissions.fromString("rwxr-xr-x"));
                Files.setPosixFilePermissions(manifest, java.nio.file.attribute.PosixFilePermissions.fromString("r--r--r--"));
            }
            command(List.of(DOCKER, "run", "--detach", "--name", name, "--read-only", "--user", "1000:1000",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--cpus", "1", "--memory", "512m",
                "--memory-swap", "512m", "--pids-limit", "64", "--log-driver", "local", LOG_OPTION, "max-size=1m",
                LOG_OPTION, "max-file=1", LOG_OPTION, "compress=false", "--tmpfs", "/tmp:rw,noexec,nosuid,size=192m,uid=1000,gid=1000",
                "--label", "com.smartsca.analysis=true", "--mount", "type=bind,source=" + input + ",target=/input,readonly", IMAGE), 30);
            waitForResult(name);
            return parse(command(List.of(DOCKER, "exec", name, "cat", "/tmp/graph.json"), 15), project, pins);
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            throw new IllegalArgumentException("Resolución Python interrumpida.");
        } catch (java.io.IOException error) {
            throw new IllegalArgumentException("No se pudo ejecutar Python aislado. Comprueba Docker y la imagen " + IMAGE + ".");
        } finally { cleanup(name, temporary); }
    }

    private static void waitForResult(String name) throws java.io.IOException, InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(180).toNanos();
        while (true) {
            if (System.nanoTime() > deadline) throw new IllegalArgumentException("Python excedió el tiempo máximo de resolución.");
            if (!command(List.of(DOCKER, "inspect", "--format", "{{.State.Status}}", name), 10).strip().equals("running"))
                throw new IllegalArgumentException("Python no pudo resolver las dependencias. Revisa conflictos, versiones y disponibilidad de wheels para Python 3.12/Linux.");
            if (command(List.of(DOCKER, "exec", name, "test", "-f", "/tmp/ready"), 10, true).equals("0")) return;
            Thread.sleep(500);
        }
    }

    private static void cleanup(String name, Path temporary) {
        boolean interrupted = Thread.interrupted();
        try { command(List.of(DOCKER, "rm", "--force", name), 15); }
        catch (InterruptedException error) { Thread.currentThread().interrupt(); }
        catch (java.io.IOException | RuntimeException ignored) { /* Container may not have been created. */ }
        if (temporary != null) try (var paths = Files.walk(temporary)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
        } catch (java.io.IOException error) {
            System.getLogger(IPipDependencyResolver.class.getName()).log(System.Logger.Level.WARNING, "No se completó la limpieza temporal Python.");
        }
        if (interrupted) Thread.currentThread().interrupt();
    }

    static DependencyGraph parse(String output, ClsProject project, Map<String, String> pins) {
        var json = JsonMapper.builder().build().readTree(output);
        if (!json.path("packages").isArray() || json.path("packages").isEmpty() || json.path("packages").size() > 1000
                || !json.path(EDGES).isArray() || json.path(EDGES).size() > 20000)
            throw new IllegalArgumentException("Resolución Python incompleta.");
        var packages = packages(json.path("packages"), pins);
        if (!packages.keySet().containsAll(pins.keySet())) throw new IllegalArgumentException("Faltan dependencias declaradas.");
        String sha = project.analyzedReference().substring("requirements-sha256:".length());
        String root = "pkg:generic/smartsca-python-project@" + sha;
        var components = new TreeMap<String, ClsComponent>();
        packages.values().forEach(component -> components.put(component.purl(), component));
        components.put(root, new ClsComponent(root, "generic", project.name(), sha,
            Map.of("inventoryMethod", ENVIRONMENT, "python", json.path("python").asString(),
                "platform", json.path("platform").asString(), "pip", json.path("pip").asString())));
        var context = new DependencyContext(".", "runtime", "runtime");
        var edges = relations(json.path(EDGES), packages, context);
        pins.keySet().forEach(name -> edges.add(new DependencyEdge(root, packages.get(name).purl(), context)));
        return new DependencyGraph(Map.of(".", root), components, edges);
    }

    private static Map<String, ClsComponent> packages(JsonNode values, Map<String, String> pins) {
        var packages = new HashMap<String, ClsComponent>();
        for (var item : values) {
            String name = item.path("name").asString();
            String version = item.path("version").asString();
            if (name.length() > 128 || !NAME.matcher(name).matches() || !VERSION.matcher(version).matches())
                throw new IllegalArgumentException("Identidad Python inválida.");
            String purl = "pkg:pypi/" + name + "@" + java.net.URLEncoder.encode(version, java.nio.charset.StandardCharsets.UTF_8);
            var component = new ClsComponent(purl, "pypi", name, version, Map.of("inventoryMethod", ENVIRONMENT,
                "relationship", pins.containsKey(name) ? "declared" : "transitive", "manifest", PinnedRequirements.FILE_NAME));
            if (packages.putIfAbsent(name, component) != null) throw new IllegalArgumentException("Paquete Python duplicado.");
        }
        return packages;
    }

    private static Set<DependencyEdge> relations(JsonNode values, Map<String, ClsComponent> packages, DependencyContext context) {
        var edges = new HashSet<DependencyEdge>();
        for (var relation : values) {
            if (!relation.isArray() || relation.size() != 2) throw new IllegalArgumentException("Relación Python inválida.");
            var parent = packages.get(relation.get(0).asString());
            var child = packages.get(relation.get(1).asString());
            if (parent == null || child == null) throw new IllegalArgumentException("Relación Python incompleta.");
            edges.add(new DependencyEdge(parent.purl(), child.purl(), context));
        }
        return edges;
    }

    private static String command(List<String> args, int seconds) throws java.io.IOException, InterruptedException {
        return command(args, seconds, false);
    }
    private static String command(List<String> args, int seconds, boolean exitOnly) throws java.io.IOException, InterruptedException {
        var process = new ProcessBuilder(args).redirectErrorStream(true).start();
        var output = new java.io.ByteArrayOutputStream();
        var failure = new java.util.concurrent.atomic.AtomicBoolean();
        Thread reader = Thread.ofPlatform().daemon().start(() -> {
            try (var input = process.getInputStream()) {
                byte[] buffer = new byte[8192];
                for (int n; (n = input.read(buffer)) != -1;) {
                    if (output.size() + n > 2 * 1024 * 1024) { failure.set(true); process.destroyForcibly(); break; }
                    output.write(buffer, 0, n);
                }
            } catch (java.io.IOException error) { failure.set(true); }
        });
        try {
            if (!process.waitFor(seconds, TimeUnit.SECONDS)) throw new IllegalArgumentException("Docker excedió el tiempo máximo.");
            reader.join(2000);
            if (failure.get() || reader.isAlive()) throw new IllegalArgumentException("Salida Python no válida o demasiado grande.");
            if (exitOnly) return Integer.toString(process.exitValue());
            if (process.exitValue() != 0) {
                String diagnostic = output.toString(java.nio.charset.StandardCharsets.UTF_8);
                System.getLogger(IPipDependencyResolver.class.getName()).log(System.Logger.Level.WARNING,
                    "Docker Python " + args.get(1) + " falló (" + process.exitValue() + "): " + diagnostic.substring(Math.max(0, diagnostic.length() - 4096)));
                throw new IllegalArgumentException("Docker no pudo completar la operación " + args.get(1) + " de Python. Comprueba el motor y la imagen de análisis.");
            }
            return output.toString(java.nio.charset.StandardCharsets.UTF_8);
        } finally { process.destroyForcibly(); }
    }
}
