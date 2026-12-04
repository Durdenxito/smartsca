package com.smartsca;

import com.smartsca.application.port.outbound.IAnalysisRepository;
import com.smartsca.domain.Evidence;
import com.smartsca.domain.EvidenceStatus;
import com.smartsca.domain.analysis.*;
import com.smartsca.domain.component.*;
import com.smartsca.domain.vulnerability.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import javax.sql.DataSource;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import static org.junit.jupiter.api.Assertions.*;

/** Real PostgreSQL, JPA and HTTP; no live providers or development database. */
@Tag("integration")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@EnabledIfEnvironmentVariable(named="SMARTSCA_TEST_DB_URL",matches=".+")
class StoredRecordIntegrationTests {
    private static final Instant TIME=Instant.parse("2026-11-20T08:12:13.123456Z");
    private static final Instant OBSERVED=Instant.parse("2026-11-20T08:12:13.123456789Z");
    private final AuthenticatedHttp http=new AuthenticatedHttp();
    private ConfigurableApplicationContext app;
    private IAnalysisRepository repository;
    private JdbcTemplate jdbc;
    private UUID owner;

    @BeforeAll void open() throws Exception {
        app=SpringApplication.run(SmartScaApplication.class,"--server.port=0","--smartsca.worker.enabled=false",
            "--smartsca.records.reconcile-enabled=false","--smartsca.enrichment.enabled=false","--logging.level.root=WARN",
            "--spring.main.banner-mode=off","--spring.datasource.url="+System.getenv("SMARTSCA_TEST_DB_URL"),
            "--spring.datasource.username="+System.getenv("SMARTSCA_DB_USER"),"--spring.datasource.password="+System.getenv("SMARTSCA_DB_PASSWORD"));
        repository=app.getBean(IAnalysisRepository.class);
        jdbc=new JdbcTemplate(app.getBean(DataSource.class));
        owner=http.owner(app);
    }
    @AfterAll void close() { if(app!=null)app.close(); }

    private ClsAnalysis sample(UUID id, String suffix, boolean python) {
        String root="pkg:maven/demo/root@1", helper="pkg:maven/demo/helper@1";
        String dependency=(python?"pkg:pypi/demo-":"pkg:maven/demo/library-")+suffix+"@1";
        var graph=new DependencyGraph(Map.of(".",root,"app",root),Map.of(
            root,new ClsComponent(root,"maven","demo:root","1",Map.of()),
            helper,new ClsComponent(helper,"maven","demo:helper","1",Map.of()),
            dependency,new ClsComponent(dependency,python?"pypi":"maven","demo:library-"+suffix,"1",Map.of("classifier","tests"))),
            Set.of(new DependencyEdge(root,helper,new DependencyContext(".","compile","compile")),
                new DependencyEdge(helper,dependency,new DependencyContext(".","runtime","runtime")),
                new DependencyEdge(root,dependency,new DependencyContext("app","runtime","runtime"))));
        var cvss=Evidence.available("https://example.invalid/osv",OBSERVED,"source-date-literal",List.of(
            new ClsAdvisory.CvssScore("3.1","CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","OSV")));
        var affected=new ClsAdvisory.AffectedPackage(python?"PyPI":"Maven","demo:library-"+suffix,"range retained verbatim",
            List.of("1","0.9"),List.of("2.1","1.9"),cvss);
        var advisory=new ClsAdvisory("DEMO-ADVISORY",Set.of("CVE-2026-0001","GHSA-demo"),"summary","description",
            List.of("https://example.invalid/first","https://example.invalid/second"),List.of(affected),cvss,"{\"original\":\""+"x".repeat(4096)+"\"}");
        var vulnerability=new ClsVulnerability("CVE-2026-0001",Set.of("CVE-2026-0001","GHSA-demo"),Map.of(
            "DEMO-ADVISORY",Evidence.available("OSV",OBSERVED,null,advisory),
            "UNAVAILABLE",new Evidence<>("OSV",OBSERVED,null,EvidenceStatus.ERROR,null,"request failed")),
            Evidence.available("EPSS",OBSERVED,null,Map.of(
                "CVE-2026-0001",Evidence.available("EPSS",OBSERVED,"2026-11-19",new ClsVulnerability.Epss(0,0)),
                "CVE-2026-0002",new Evidence<>("EPSS",OBSERVED,null,EvidenceStatus.NO_DISPONIBLE,null,"no data"))),
            Evidence.available("KEV",OBSERVED,null,Map.of(
                "CVE-2026-0001",Evidence.available("KEV",OBSERVED,null,false),
                "CVE-2026-0002",new Evidence<>("KEV",OBSERVED,null,EvidenceStatus.ERROR,null,"unavailable"))));
        var snapshot=new VulnerabilitySnapshot(List.of(new Finding(dependency,vulnerability.id())),List.of(vulnerability),Map.of(
            dependency,Evidence.available("OSV",OBSERVED,null,List.of("CVE-2026-0001","GHSA-demo")),
            helper,Evidence.available("OSV",OBSERVED,null,List.of())));
        var project=new ClsProject("records-"+id.toString().substring(0,8),"Stored records","catalog:fixture","sha:test",
            Set.of(".","app"),Set.of("selected","available-only"),python?"pypi":"maven");
        return new ClsAnalysis(id,project,new AnalysisConfiguration(Set.of(".","app"),Set.of("selected"),Set.of("compile","runtime"),
            python?"python-declared-v1":"java-21",null),AnalysisStatus.FINALIZADO,"RESULTADOS_DISPONIBLES",TIME,TIME,TIME,
            "test",List.of("original diagnostic"),Map.of("resolver","fixture"),graph,snapshot,null,null);
    }
    private UUID save(ClsAnalysis value) { repository.save(value,owner);return value.id(); }
    private boolean verified(UUID id) {
        return Boolean.TRUE.equals(jdbc.queryForObject("select coalesce((select verified from analysis_record_state where analysis_id=?),false)",Boolean.class,id));
    }
    private long count(String table,UUID id) {
        return jdbc.queryForObject("select count(*) from "+table+" where analysis_id=?",Long.class,id);
    }
    private void removeProjection(UUID id) { jdbc.update("delete from analysis_record_state where analysis_id=?",id); }

    @Test void preservesTheCompleteSnapshotAndTypedZeroFalseUnknownAndListOrder() {
        var value=sample(UUID.randomUUID(),"roundtrip",false);save(value);
        assertTrue(verified(value.id()));
        assertEquals(value,repository.get(value.id(),owner).orElseThrow());
        assertTrue(jdbc.queryForObject("select sca_relational_payload(?)=sca_legacy_payload(?)",Boolean.class,value.id(),value.id()));
        assertEquals(1,count("analysis_findings",value.id()));
        assertEquals(3,count("analysis_dependency_edges",value.id()));
        var sources=repository.readSources(value.id(),owner).orElseThrow().vulnerabilitySnapshot();
        var v=sources.vulnerabilities().getFirst();
        assertEquals(0,v.epssByCve().value().get("CVE-2026-0001").value().probability());
        assertEquals(false,v.kevByCve().value().get("CVE-2026-0001").value());
        assertEquals(OBSERVED,v.kevByCve().value().get("CVE-2026-0001").collectedAt());
        assertEquals(EvidenceStatus.ERROR,v.kevByCve().value().get("CVE-2026-0002").status());
        assertNull(v.kevByCve().value().get("CVE-2026-0002").value());
        assertEquals(List.of("2.1","1.9"),v.advisories().get("DEMO-ADVISORY").value().affected().getFirst().fixedVersions());
        assertEquals(2,count("analysis_selected_scopes",value.id()));
    }

    @Test void preservesLongIdentitiesWithoutIndexTruncation() {
        var value=sample(UUID.randomUUID(),"long".repeat(2500),false);save(value);
        assertEquals(value.dependencyGraph(),repository.readResolution(value.id(),owner).orElseThrow().dependencyGraph());
        assertEquals(value.vulnerabilitySnapshot(),repository.readSources(value.id(),owner).orElseThrow().vulnerabilitySnapshot());
        assertEquals(3,count("analysis_components",value.id()));
    }

    @Test void preservesRepeatedPositionsAndDifferentObservationsForTheSameHistoricalIdentifier() {
        var base=sample(UUID.randomUUID(),"occurrences",false);
        var first=base.vulnerabilitySnapshot().vulnerabilities().getFirst();
        var second=new ClsVulnerability(first.id(),first.aliases(),first.advisories(),first.epssByCve(),
            new Evidence<>("KEV variant",OBSERVED,null,EvidenceStatus.ERROR,null,"different observation"));
        var finding=base.vulnerabilitySnapshot().findings().getFirst();
        var snapshot=new VulnerabilitySnapshot(List.of(finding,finding),List.of(first,second),base.vulnerabilitySnapshot().componentQueries());
        var value=new ClsAnalysis(base.id(),base.project(),base.configuration(),base.status(),base.currentStep(),TIME,TIME,TIME,
            "test",base.diagnostics(),base.environmentVersions(),base.dependencyGraph(),snapshot,null,null);
        save(value);
        assertEquals(1,count("analysis_findings",value.id()));
        assertEquals(2,count("analysis_finding_occurrences",value.id()));
        assertEquals(2,count("analysis_vulnerabilities",value.id()));
        assertEquals(value,repository.get(value.id(),owner).orElseThrow());
        removeProjection(value.id());repository.reconcileStored(100);
        assertTrue(verified(value.id()));
        assertEquals(snapshot,repository.readSources(value.id(),owner).orElseThrow().vulnerabilitySnapshot());
    }

    @Test void retainsBothNumericAndIsoCollectionDatesWithoutLosingNanoseconds() {
        var value=sample(UUID.randomUUID(),"dates",false);save(value);
        assertTrue(jdbc.queryForObject("select exists(select 1 from analysis_evidence where analysis_id=? and jsonb_typeof(collected_at)='number')",Boolean.class,value.id()));
        String dependency=value.vulnerabilitySnapshot().findings().getFirst().componentPurl();
        removeProjection(value.id());
        jdbc.update("update analyses set vulnerability_snapshot=jsonb_set(vulnerability_snapshot,ARRAY['componentQueries',?,'collectedAt'],to_jsonb(cast(? as text))) where id=?",
            dependency,OBSERVED.toString(),value.id());
        repository.reconcileStored(100);assertTrue(verified(value.id()));
        assertEquals(OBSERVED,repository.readSources(value.id(),owner).orElseThrow().vulnerabilitySnapshot().componentQueries().get(dependency).collectedAt());
        assertTrue(jdbc.queryForObject("select exists(select 1 from analysis_evidence where analysis_id=? and jsonb_typeof(collected_at)='string')",Boolean.class,value.id()));
        assertTrue(jdbc.queryForObject("select sca_relational_payload(?)=sca_legacy_payload(?)",Boolean.class,value.id(),value.id()));
    }

    @Test void distinguishesAbsentSectionsFromObservedEmptySections() {
        var template=sample(UUID.randomUUID(),"empty",true);
        var empty=new ClsAnalysis(template.id(),template.project(),template.configuration(),AnalysisStatus.FINALIZADO,"DONE",TIME,TIME,TIME,
            "test",List.of(),Map.of(),new DependencyGraph(Map.of(),Map.of(),Set.of()),new VulnerabilitySnapshot(List.of(),List.of(),Map.of()),null,null);
        save(empty);
        var absent=new ClsAnalysis(UUID.randomUUID(),template.project(),template.configuration(),AnalysisStatus.EN_COLA,"EN_COLA",TIME,null,null,
            "test",List.of(),Map.of(),null,null,null,null);
        save(absent);
        assertTrue(verified(empty.id()));assertTrue(verified(absent.id()));
        assertEquals(empty,repository.get(empty.id(),owner).orElseThrow());
        assertNotNull(repository.readSources(empty.id(),owner).orElseThrow().vulnerabilitySnapshot());
        assertNull(repository.readSources(absent.id(),owner).orElseThrow().vulnerabilitySnapshot());
        assertFalse(repository.readInventory(absent.id(),owner).orElseThrow().vulnerabilitiesAvailable());
        assertTrue(repository.readInventory(empty.id(),owner).orElseThrow().vulnerabilitiesAvailable());
        jdbc.update("update analyses set status='FALLIDO' where id=?",absent.id());
    }

    @Test void backfillIsRepeatableAndFallbackPreservesLegacyData() {
        var value=sample(UUID.randomUUID(),"backfill",true);save(value);removeProjection(value.id());
        assertEquals(value,repository.get(value.id(),owner).orElseThrow());
        assertTrue(repository.reconcileStored(100)>0);assertTrue(verified(value.id()));
        var componentIds=jdbc.queryForList("select component_id from analysis_components where analysis_id=? order by ordinal",UUID.class,value.id());
        repository.reconcileStored(100);
        assertEquals(componentIds,jdbc.queryForList("select component_id from analysis_components where analysis_id=? order by ordinal",UUID.class,value.id()));
        assertEquals(value,repository.get(value.id(),owner).orElseThrow());
        jdbc.update("update analysis_record_state set verified=false where analysis_id=?",value.id());
        assertEquals(value,repository.get(value.id(),owner).orElseThrow());
        repository.reconcileStored(100);assertTrue(verified(value.id()));
    }

    @Test void oneInvalidLegacyRecordDoesNotPoisonOtherRecordsOrChangeItsFunctionalState() {
        var bad=sample(UUID.randomUUID(),"invalid",false);var good=sample(UUID.randomUUID(),"valid",false);
        save(bad);save(good);removeProjection(bad.id());removeProjection(good.id());
        jdbc.update("update analyses set vulnerability_snapshot=jsonb_set(vulnerability_snapshot,'{findings,0,componentPurl}','\"pkg:maven/missing/not-in-graph@1\"') where id=?",bad.id());
        repository.reconcileStored(100);
        assertFalse(verified(bad.id()));assertTrue(verified(good.id()));
        assertEquals(AnalysisStatus.FINALIZADO,repository.readStatus(bad.id(),owner).orElseThrow().status());
        assertNotNull(jdbc.queryForObject("select failure_code from analysis_record_state where analysis_id=?",String.class,bad.id()));
        assertEquals(0,count("analysis_components",bad.id()));
        assertEquals("pkg:maven/missing/not-in-graph@1",repository.readSources(bad.id(),owner).orElseThrow().vulnerabilitySnapshot().findings().getFirst().componentPurl());
    }

    @Test void foreignKeysAndUniqueConstraintsRejectCrossSnapshotReferencesAndInvalidEvidence() {
        var first=sample(UUID.randomUUID(),"first",false);var second=sample(UUID.randomUUID(),"second",false);save(first);save(second);
        UUID left=jdbc.queryForObject("select component_id from analysis_components where analysis_id=? order by ordinal limit 1",UUID.class,first.id());
        UUID right=jdbc.queryForObject("select component_id from analysis_components where analysis_id=? order by ordinal limit 1",UUID.class,second.id());
        assertThrows(DataIntegrityViolationException.class,()->jdbc.update("insert into analysis_module_roots(analysis_id,module,component_id) values(?,?,?)",first.id(),"cross",right));
        assertThrows(DataIntegrityViolationException.class,()->jdbc.update("insert into analysis_dependency_edges(analysis_id,ordinal,parent_id,child_id,module,original_scope,normalized_context) values(?,999,?,?,'app','runtime','runtime')",first.id(),left,right));
        assertThrows(DataIntegrityViolationException.class,()->jdbc.update("insert into analysis_findings select analysis_id,999,component_id,vulnerability_id from analysis_findings where analysis_id=?",first.id()));
        assertThrows(DataIntegrityViolationException.class,()->jdbc.update("update analysis_kev_observations set listed=null where analysis_id=? and has_value",first.id()));
        assertThrows(DataIntegrityViolationException.class,()->jdbc.update("update analysis_epss_observations set probability=-1 where analysis_id=? and has_value",first.id()));
        assertThrows(DataIntegrityViolationException.class,()->jdbc.update("insert into analysis_cvss_vectors(analysis_id,evidence_id,ordinal,version) select analysis_id,evidence_id,999,'3.1' from analysis_evidence where analysis_id=? and not has_value limit 1",first.id()));
    }

    @Test void terminalWriteAndArtifactRollBackTogetherAndRetryDoesNotDuplicateRows() {
        var finished=sample(UUID.randomUUID(),"atomic",false);
        var queued=new ClsAnalysis(finished.id(),finished.project(),finished.configuration(),AnalysisStatus.EN_COLA,"EN_COLA",TIME,null,null,
            "test",List.of(),Map.of(),null,null,null,null);save(queued);
        jdbc.update("update analyses set status='EN_EJECUCION',started_at=? where id=?",java.sql.Timestamp.from(TIME),finished.id());
        var artifact=new AnalysisArtifact("1.6",TIME,AnalysisArtifact.digest("{}"),"{}");
        var transactions=new TransactionTemplate(app.getBean(PlatformTransactionManager.class));
        assertThrows(IllegalStateException.class,()->transactions.executeWithoutResult(status->{repository.finish(finished,artifact);throw new IllegalStateException("test rollback");}));
        assertEquals(AnalysisStatus.EN_EJECUCION,repository.readStatus(finished.id(),owner).orElseThrow().status());
        assertEquals(0,count("analysis_findings",finished.id()));
        assertEquals(0,count("analysis_artifacts",finished.id()));
        repository.finish(finished,artifact);repository.finish(finished,artifact);
        assertEquals(1,count("analysis_artifacts",finished.id()));assertEquals(1,count("analysis_findings",finished.id()));
        assertEquals(artifact,repository.readSbom(finished.id(),owner).orElseThrow());
        assertEquals(finished,repository.get(finished.id(),owner).orElseThrow());
    }

    @Test void readRollbackSwitchUsesOriginalDocumentsWithoutRebuildingAnything() {
        var value=sample(UUID.randomUUID(),"read-switch",false);save(value);
        var shared=org.springframework.orm.jpa.SharedEntityManagerCreator.createSharedEntityManager(app.getBean(jakarta.persistence.EntityManagerFactory.class));
        var legacy=new com.smartsca.adapter.outbound.persistence.IJpaAnalysisRepository(shared,false);
        assertEquals(repository.get(value.id(),owner),legacy.get(value.id(),owner));
        assertEquals(repository.readResolution(value.id(),owner),legacy.readResolution(value.id(),owner));
        assertEquals(repository.readSources(value.id(),owner),legacy.readSources(value.id(),owner));
        assertEquals(repository.readInventory(value.id(),owner),legacy.readInventory(value.id(),owner));
    }

    @Test void convertedHttpReadsAndExportsRemainPrivateAndNoOwnerIsAssignedToLegacyRecords() throws Exception {
        var value=sample(UUID.randomUUID(),"private",false);save(value);
        var unassigned=sample(UUID.randomUUID(),"unassigned",false);repository.save(unassigned);
        var stranger=new AuthenticatedHttp();stranger.owner(app);
        for(String suffix:List.of("","/status","/resolution","/inventory","/sources","/interpretation","/components","/graph?module=.","/export")) {
            assertEquals(200,http.call(app,"/api/analyses/"+value.id()+suffix,null).statusCode(),suffix);
            assertEquals(404,stranger.call(app,"/api/analyses/"+value.id()+suffix,null).statusCode(),suffix);
        }
        assertTrue(repository.get(unassigned.id(),owner).isEmpty());
        assertNull(jdbc.queryForObject("select owner_id from analyses where id=?",UUID.class,unassigned.id()));
        assertTrue(verified(unassigned.id()));
    }

    @Test void concurrentClaimsStayUniqueAndActiveRowsAreNotBackfilled() throws Exception {
        // Other integration classes share this disposable database and may leave queued fixtures.
        while(repository.claimNextPending().isPresent())repository.failInterrupted();
        Set<UUID> ids=new HashSet<>();
        for(int i=0;i<4;i++) {
            var sample=sample(UUID.randomUUID(),"claim"+i,false);
            var queued=new ClsAnalysis(sample.id(),sample.project(),sample.configuration(),AnalysisStatus.EN_COLA,"EN_COLA",TIME,null,null,
                "test",List.of(),Map.of(),null,null,null,null);save(queued);ids.add(queued.id());
        }
        var claimed=ConcurrentHashMap.<UUID>newKeySet();
        try(var executor=Executors.newFixedThreadPool(2)) {
            var actions=List.<Callable<Void>>of(()->{for(int i=0;i<2;i++)assertTrue(claimed.add(repository.claimNextPending().orElseThrow().id()));return null;},
                ()->{for(int i=0;i<2;i++)assertTrue(claimed.add(repository.claimNextPending().orElseThrow().id()));return null;});
            for(var future:executor.invokeAll(actions))future.get();
        }
        assertEquals(ids,claimed);
        UUID active=ids.iterator().next();removeProjection(active);repository.reconcileStored(100);
        assertFalse(verified(active));
        for(UUID id:ids)jdbc.update("update analyses set status='FALLIDO' where id=?",id);
        repository.reconcileStored(100);assertTrue(verified(active));
    }

    @Test void boundedBatchesResumeAndLargeGraphLookupsUseAnIndex() {
        var value=sample(UUID.randomUUID(),"plan",false);save(value);removeProjection(value.id());
        var nullBatch=assertThrows(org.springframework.dao.DataAccessException.class,
            ()->jdbc.queryForObject("select sca_reconcile_batch(NULL)",Integer.class));
        assertEquals("22023",assertInstanceOf(java.sql.SQLException.class,nullBatch.getMostSpecificCause()).getSQLState());
        assertFalse(verified(value.id()),"A rejected batch must not start converting records");
        assertThrows(RuntimeException.class,()->repository.reconcileStored(0));
        for(int i=0;i<5&&!verified(value.id());i++)repository.reconcileStored(1);
        assertTrue(verified(value.id()));
        var components=new HashMap<String,ClsComponent>();
        var edges=new HashSet<DependencyEdge>();
        String root="pkg:maven/demo/large-root@1";
        components.put(root,new ClsComponent(root,"maven","demo:large-root","1",Map.of()));
        for(int i=0;i<2000;i++) {
            String purl="pkg:maven/demo/leaf-"+i+"@1";
            components.put(purl,new ClsComponent(purl,"maven","demo:leaf-"+i,"1",Map.of()));
            edges.add(new DependencyEdge(root,purl,new DependencyContext("app","runtime","runtime")));
        }
        var large=sample(UUID.randomUUID(),"large",false);
        var graph=new DependencyGraph(Map.of("app",root),components,edges);
        save(new ClsAnalysis(large.id(),large.project(),large.configuration(),AnalysisStatus.FINALIZADO,"DONE",TIME,TIME,TIME,
            "test",List.of(),Map.of(),graph,null,null,null));
        assertEquals(graph,repository.readResolution(large.id(),owner).orElseThrow().dependencyGraph());
        jdbc.execute("analyze analysis_dependency_edges");
        UUID child=jdbc.queryForObject("select component_id from analysis_components where analysis_id=? and graph_key_hash=sca_identity_key(?)",UUID.class,large.id(),"pkg:maven/demo/leaf-1999@1");
        String plan=String.join("\n",jdbc.queryForList("explain (analyze,buffers,format text) select ordinal from analysis_dependency_edges where analysis_id=? and child_id=?",String.class,large.id(),child));
        assertTrue(plan.contains("Execution Time"));
        assertTrue(plan.contains("analysis_edges_child"),plan);
        assertEquals(1,jdbc.queryForObject("select count(*) from analysis_module_roots where analysis_id=? and module='app'",Long.class,value.id()));
    }
}
