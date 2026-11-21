package com.smartsca.configuration;

import com.smartsca.SmartScaApplication;
import com.smartsca.adapter.outbound.maven.IFixtureProjectSource;
import com.smartsca.adapter.outbound.persistence.IJpaAnalysisRepository;
import com.smartsca.application.port.inbound.*;
import com.smartsca.application.port.outbound.*;
import com.smartsca.application.service.*;
import jakarta.persistence.EntityManager;
import java.nio.file.Path;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import com.smartsca.adapter.outbound.maven.IMavenDependencyResolver;
import com.smartsca.adapter.inbound.job.IAnalysisWorker;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.EnableScheduling;
import java.time.Duration;

/** Connects the pure application core with its concrete adapters. */
@Configuration @EnableScheduling
public class AnalysisConfigurationBeans {
    @Bean IGetAnalysisMetricsUseCase analysisMetrics(IAnalysisRepository repository, ICurrentUser user) {
        return new ServicioAnalysisMetrics(repository,user);
    }
    @Bean IProjectSource projects(@Value("${smartsca.fixtures-root}") String root,
                                @Value("${smartsca.imports-root}") String imports) {
        return new com.smartsca.adapter.outbound.maven.IImportedProjectSource(Path.of(root), Path.of(imports));
    }
    @Bean IAnalysisRepository analyses(EntityManager manager, @Value("${smartsca.records.read-enabled:true}") boolean relationalReads) {
        return new IJpaAnalysisRepository(manager,relationalReads);
    }
    @Bean IStartAnalysisUseCase startAnalysis(IProjectSource projects, IAnalysisRepository analyses, ICurrentUser user) {
        String version = SmartScaApplication.class.getPackage().getImplementationVersion();
        return new ServicioStartAnalysis(projects, analyses, version == null ? "development" : version, user);
    }
    @Bean ServicioQueryAnalysis queryAnalysis(IAnalysisRepository analyses, ICurrentUser user) { return new ServicioQueryAnalysis(analyses, user); }
    @Bean ISbomExporter sbomExporter() { return new com.smartsca.adapter.outbound.sbom.ICycloneDxSbomExporter(); }
    @Bean IExportAnalysisUseCase exportAnalysis(IAnalysisRepository analyses, ICurrentUser user) { return new ServicioExportAnalysis(analyses, user); }
    @Bean IDependencyResolver dependencyResolver(IProjectSource projects,
                                                @Value("${smartsca.maven.timeout-seconds:180}") long seconds) {
        return new ServicioSelectingDependencyResolver(java.util.Map.of("maven", new IMavenDependencyResolver(projects, Duration.ofSeconds(seconds)),
            "pypi", new com.smartsca.adapter.outbound.python.IPythonDependencyResolver(projects)));
    }
    @Bean com.smartsca.adapter.outbound.IExternalJsonClient externalJson(@Value("${smartsca.enrichment.enabled:true}") boolean enabled, io.micrometer.core.instrument.MeterRegistry meters) {
        return new com.smartsca.adapter.outbound.IExternalJsonClient(enabled, java.time.Clock.systemUTC(), meters);
    }
    @Bean IVulnerabilitySource vulnerabilitySource(com.smartsca.adapter.outbound.IExternalJsonClient http) {
        return new com.smartsca.adapter.outbound.osv.IOsvApiAdapter(http);
    }
    @Bean IExploitSignalsSource exploitSignals(com.smartsca.adapter.outbound.IExternalJsonClient http) {
        var epss = new com.smartsca.adapter.outbound.epss.IEpssApiAdapter(http);
        var kev = new com.smartsca.adapter.outbound.kev.IKevCatalogAdapter(http);
        return new IExploitSignalsSource() {
            public java.util.Map<String, com.smartsca.domain.Evidence<com.smartsca.domain.vulnerability.ClsVulnerability.Epss>> epss(java.util.Set<String> cves) { return epss.lookup(cves); }
            public java.util.Map<String, com.smartsca.domain.Evidence<Boolean>> kev(java.util.Set<String> cves) { return kev.lookup(cves); }
        };
    }
    @Bean ServicioEnrichAnalysis enrichment(IVulnerabilitySource vulnerabilities, IExploitSignalsSource signals) {
        return new ServicioEnrichAnalysis(vulnerabilities, signals);
    }
    @Bean IAnalysisInterpreter analysisInterpreter() {
        return new com.smartsca.adapter.outbound.ai.IUnconfiguredAnalysisInterpreter();
    }
    @Bean(destroyMethod = "close") ServicioRunAnalysis runAnalysis(IAnalysisRepository analyses, IDependencyResolver resolver, ServicioEnrichAnalysis enrichment,
                                                               IAnalysisInterpreter interpreter, ISbomExporter sbom,
                                                               @Value("${smartsca.worker.concurrency:1}") int concurrency) {
        return new ServicioRunAnalysis(analyses, resolver, enrichment, interpreter, sbom, concurrency, IMavenDependencyResolver.VERSIONS);
    }
    @Bean @ConditionalOnProperty(name = "smartsca.worker.enabled", havingValue = "true", matchIfMissing = true)
    IAnalysisWorker worker(IRunPendingAnalysesUseCase useCase, @Value("${smartsca.records.reconcile-enabled:false}") boolean reconcileEnabled) {
        return new IAnalysisWorker(useCase,reconcileEnabled);
    }
}
