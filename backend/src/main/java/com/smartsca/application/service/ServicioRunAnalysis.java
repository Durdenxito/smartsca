package com.smartsca.application.service;
import com.smartsca.application.port.inbound.IRunPendingAnalysesUseCase;
import com.smartsca.application.port.outbound.*;
import com.smartsca.domain.analysis.*;
import java.util.*;
import java.util.concurrent.*;

/** Claims only free executor slots; PostgreSQL remains the queue's source of truth. */
public final class ServicioRunAnalysis implements IRunPendingAnalysesUseCase, AutoCloseable {
    private final IAnalysisRepository analyses;
    private final IDependencyResolver resolver;
    private final ServicioEnrichAnalysis enrichment;
    private final IAnalysisInterpreter interpreter;
    private final ExecutorService executor;
    private final Semaphore slots;
    private final Map<String, String> versions;
    // ponytail: retain at most concurrency results in this process; restart recovery remains PostgreSQL-backed.
    private final Map<UUID, ClsAnalysis> pendingResults = new HashMap<>();
    public ServicioRunAnalysis(IAnalysisRepository analyses, IDependencyResolver resolver, ServicioEnrichAnalysis enrichment, IAnalysisInterpreter interpreter, int concurrency, Map<String, String> versions) {
        if (concurrency < 1 || concurrency > 4) throw new IllegalArgumentException("Concurrencia admitida: 1 a 4.");
        this.analyses = analyses;
        this.resolver = resolver;
        this.enrichment = enrichment;
        this.interpreter = interpreter;
        this.versions = Map.copyOf(versions);
        this.slots = new Semaphore(concurrency);
        this.executor = Executors.newFixedThreadPool(concurrency);
    }
    @Override public synchronized void runPending(int maxConcurrent) {
        persistCompleted();
        for (int i = 0; i < maxConcurrent && slots.tryAcquire(); i++) {
            try {
                var next = analyses.claimNextPending();
                if (next.isEmpty()) { slots.release(); break; }
                executor.submit(() -> run(next.get()));
            } catch (RuntimeException error) { slots.release(); throw error; }
        }
    }
    private void run(ClsAnalysis analysis) {
        boolean retained = false;
        try {
            ClsAnalysis result;
            try {
                var graph = resolver.resolve(analysis.project(), analysis.configuration());
                analyses.updateStep(analysis.id(), "CONSULTANDO_EVIDENCIAS_EXTERNAS");
                var snapshot = enrichment.enrich(graph, analysis.configuration());
                analyses.updateStep(analysis.id(), "INTERPRETANDO_EVIDENCIAS");
                AnalysisInterpretation interpretation = null;
                var diagnostics = new ArrayList<String>();
                boolean pip = analysis.configuration().resolvesPythonDependencies();
                diagnostics.add(resolutionMessage(analysis) + snapshot.findings().size() + " hallazgos identificados.");
                if (analysis.project().ecosystem().equals("pypi")) diagnostics.add(pip
                    ? "Python: dependencias directas y transitivas resueltas para Python 3.12/Linux sin instalar ni ejecutar el proyecto."
                    : "Python: se analizan las versiones declaradas en requirements.txt, sin inferir dependencias transitivas.");
                try {
                    var dossier = ServicioAnalysisEvidenceBuilder.build(analysis, graph, snapshot);
                    interpretation = Objects.requireNonNull(interpreter.interpret(dossier));
                    if (!dossier.equals(interpretation.evidence())) throw new IllegalArgumentException("El informe no corresponde a la instantánea.");
                }
                catch (RuntimeException unavailable) {
                    interpretation = null;
                    diagnostics.add("La explicación de IA no está disponible. Se conservan el inventario y las evidencias para su consulta.");
                }
                result = analysis.finished(AnalysisStatus.FINALIZADO, "RESULTADOS_DISPONIBLES", diagnostics,
                    versionsFor(analysis), graph, snapshot, null, null).withInterpretation(interpretation);
            } catch (RuntimeException error) {
                String message = error instanceof IllegalArgumentException && error.getMessage() != null
                    ? error.getMessage() : "No se pudo completar el inventario de dependencias.";
                result = analysis.finished(AnalysisStatus.FALLIDO, "RESOLUCION_FALLIDA", List.of(message), versionsFor(analysis), null, null, null, null);
            }
            synchronized (this) {
                pendingResults.put(result.id(), result);
                retained = true;
                persistCompleted();
            }
        } catch (RuntimeException error) {
            System.getLogger(ServicioRunAnalysis.class.getName()).log(System.Logger.Level.ERROR,
                "No se pudo persistir el resultado del análisis " + analysis.id(), error);
        } finally { if (!retained) slots.release(); }
    }
    private Map<String, String> versionsFor(ClsAnalysis analysis) {
        if (!analysis.project().ecosystem().equals("pypi")) return versions;
        if (analysis.configuration().resolvesPythonDependencies())
            return Map.of("inventoryMethod", AnalysisConfiguration.PYTHON_WHEELS, "image", "smartsca-python:3.12-pip26.3", "execution", "wheel metadata only; project not executed");
        return Map.of("inventoryMethod", "requirements-pinned-v1", "execution", "static manifest; Python not executed");
    }
    private static String resolutionMessage(ClsAnalysis analysis) {
        if (!analysis.project().ecosystem().equals("pypi")) return "Resolución Maven completada. ";
        if (analysis.configuration().resolvesPythonDependencies()) return "Resolución Python completada. ";
        return "Inventario Python declarado completado. ";
    }
    /** Called under this worker's monitor; a failed write keeps the snapshot and its executor slot. */
    private void persistCompleted() {
        var pending = pendingResults.values().iterator();
        while (pending.hasNext()) {
            var result = pending.next();
            try {
                analyses.finish(result);
                pending.remove();
                slots.release();
            } catch (RuntimeException error) {
                System.getLogger(ServicioRunAnalysis.class.getName()).log(System.Logger.Level.ERROR,
                    "Resultado pendiente de persistir; se reintentará para " + result.id(), error);
            }
        }
    }
    @Override public void failInterrupted() { analyses.failInterrupted(); }
    @Override public int reconcileStored(int batchSize) { return analyses.reconcileStored(batchSize); }
    @Override public void close() {
        executor.shutdownNow();
        try { executor.awaitTermination(30, TimeUnit.SECONDS); }
        catch (InterruptedException error) { Thread.currentThread().interrupt(); }
    }
}
