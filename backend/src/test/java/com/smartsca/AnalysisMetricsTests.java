package com.smartsca;

import com.smartsca.application.port.inbound.IGetAnalysisMetricsUseCase.*;
import com.smartsca.application.port.outbound.IAnalysisRepository;
import com.smartsca.application.service.ServicioAnalysisMetrics;
import com.smartsca.domain.analysis.ClsAnalysis;
import com.smartsca.domain.vulnerability.*;
import com.smartsca.domain.*;
import java.lang.reflect.Proxy;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AnalysisMetricsTests {
    static Input input(ClsAnalysis a) { return new Input(a.project().name(),a.project().id(),a.project().ecosystem(),a.project().sourceReference(),
        a.project().analyzedReference(),a.configuration().modules(),a.configuration().scopes(),a.status(),a.createdAt(),a.finishedAt(),a.dependencyGraph(),a.vulnerabilitySnapshot()); }
    static ServicioAnalysisMetrics service(Input input) {
        var repository=(IAnalysisRepository)Proxy.newProxyInstance(IAnalysisRepository.class.getClassLoader(),new Class<?>[]{IAnalysisRepository.class},
            (proxy,method,args) -> { if(method.getName().equals("readMetrics"))return Optional.of(input);throw new AssertionError("Unexpected repository call: "+method); });
        return new ServicioAnalysisMetrics(repository,UUID::randomUUID);
    }
    @Test void deduplicatesPairsAliasesScopesAndCvesAndPreservesObservedZeroAndFalse() {
        var a=MetricsFixtures.analysis(UUID.randomUUID(),27,true);var service=service(input(a));
        var result=service.metrics(a.id(),null,null,0.1);
        assertEquals(27,result.dependencies());assertEquals(27,result.findings());assertEquals(27,result.affectedComponents());
        assertEquals(1,result.fixable());assertEquals(27,result.severity().get("critical"));assertEquals(1,result.signals().size());
        assertEquals(27L,result.sourceCoverage().get("MISSING"));
        assertEquals(false,result.signals().getFirst().kev());assertEquals(0,result.signals().getFirst().epss());
        assertEquals(20,service.findings(a.id(),null,null,"critical",null,null,null,null,null,null,0).items().size());
        assertEquals(7,service.findings(a.id(),null,null,"critical",null,null,null,null,null,null,20).items().size());
        assertEquals(0,service.findings(a.id(),null,null,null,null,null,null,null,null,0.1,0).total());
        assertEquals(1,service.findings(a.id(),null,null,null,null,null,null,true,null,null,0).total());
    }
    @Test void missingSnapshotsStayUnknownAndInvalidSelectionsAreRejected() {
        var a=MetricsFixtures.analysis(UUID.randomUUID(),2,false);var service=service(input(a));
        assertNull(service.metrics(a.id(),null,null,0.1).findings());
        assertEquals(2,service.metrics(a.id(),null,null,0.1).dependencies());
        assertThrows(IllegalArgumentException.class,()->service.metrics(a.id(),"other",null,0.1));
        assertThrows(IllegalArgumentException.class,()->service.metrics(a.id(),null,"test",0.1));
        assertThrows(IllegalArgumentException.class,()->service.metrics(a.id(),null,null,Double.NaN));
        var original=input(a);var noGraph=new Input(original.projectName(),original.projectId(),original.ecosystem(),original.sourceReference(),original.analyzedReference(),
            original.modules(),original.scopes(),original.status(),original.createdAt(),original.finishedAt(),null,null);
        assertNull(service(noGraph).metrics(a.id(),null,null,0.1).dependencies());
    }
    @Test void filtersAreTheSamePopulationAsSummaryAndDetailIsExact() {
        var a=MetricsFixtures.analysis(UUID.randomUUID(),3,true);var service=service(input(a));
        assertEquals(3,service.findings(a.id(),".","runtime",null,MetricsFixtures.CVE,null,null,null,false,null,0).total());
        assertEquals(0,service.findings(a.id(),null,null,"unknown",null,null,null,null,null,null,0).total());
        assertEquals(List.of("2"),service.finding(a.id(),MetricsFixtures.component("lib-0").purl(),MetricsFixtures.CVE).finding().fixedVersions());
        assertThrows(NoSuchElementException.class,()->service.finding(a.id(),MetricsFixtures.component("root").purl(),MetricsFixtures.CVE));
    }
    @Test void ignoresOtherCvssVersionsAndInvalidVectorsButPreservesAValidZero() {
        var a=MetricsFixtures.analysis(UUID.randomUUID(),2,true);var input=input(a);var v=a.vulnerabilitySnapshot().vulnerabilities().getFirst();
        for(var vector:List.of("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","invalid","CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")) {
            var scores=MetricsFixtures.evidence(List.of(new ClsAdvisory.CvssScore(vector.startsWith("CVSS:3.0")?"3.0":"3.1",vector,"fixture")));
            var advisory=new ClsAdvisory("test",Set.of(),"summary","description",List.of(),List.of(),scores,"{}");
            var changed=new ClsVulnerability(v.id(),v.aliases(),Map.of("test",MetricsFixtures.evidence(advisory)),v.epssByCve(),v.kevByCve());
            var snapshot=new VulnerabilitySnapshot(a.vulnerabilitySnapshot().findings(),List.of(changed),Map.of());
            var data=new Input(input.projectName(),input.projectId(),input.ecosystem(),input.sourceReference(),input.analyzedReference(),input.modules(),input.scopes(),input.status(),input.createdAt(),input.finishedAt(),input.graph(),snapshot);
            assertEquals(2L,service(data).metrics(a.id(),null,null,0.1).severity().get(vector.contains("C:N/I:N/A:N")?"none":"unknown"));
        }
    }
    @Test void errorsAreUnknownAndPythonDoesNotClaimATransitiveCount() {
        var a=MetricsFixtures.analysis(UUID.randomUUID(),1,true);var input=input(a);var v=a.vulnerabilitySnapshot().vulnerabilities().getFirst();
        var changed=new ClsVulnerability(v.id(),v.aliases(),v.advisories(),new Evidence<>("epss",MetricsFixtures.TIME,null,EvidenceStatus.ERROR,null,"offline"),
            new Evidence<>("kev",MetricsFixtures.TIME,null,EvidenceStatus.ERROR,null,"offline"));
        var snapshot=new VulnerabilitySnapshot(a.vulnerabilitySnapshot().findings(),List.of(changed),Map.of());
        var data=new Input(input.projectName(),input.projectId(),"pypi",input.sourceReference(),input.analyzedReference(),input.modules(),input.scopes(),input.status(),input.createdAt(),input.finishedAt(),input.graph(),snapshot);
        var result=service(data).metrics(a.id(),null,null,0.1);
        assertNull(result.direct());assertNull(result.transitive());assertNull(result.signals().getFirst().epss());assertNull(result.signals().getFirst().kev());
        assertThrows(IllegalArgumentException.class,()->service(data).dependencies(a.id(),null,null,null,false,null,0));
    }
    @Test void unrelatedPackagesCannotInflateTheCvssOrPublishedFixCount() {
        var a=MetricsFixtures.analysis(UUID.randomUUID(),2,true);var source=input(a);var v=a.vulnerabilitySnapshot().vulnerabilities().getFirst();
        var original=v.advisories().values().iterator().next().value();
        var wrong=new ClsAdvisory("wrong",Set.of(),"unrelated","description",List.of(),List.of(new ClsAdvisory.AffectedPackage("Maven","demo:other","",List.of(),List.of("99"),original.cvss())),original.cvss(),"{}");
        var changed=new ClsVulnerability(v.id(),v.aliases(),Map.of("wrong",MetricsFixtures.evidence(wrong)),v.epssByCve(),v.kevByCve());
        var snapshot=new VulnerabilitySnapshot(a.vulnerabilitySnapshot().findings(),List.of(changed),Map.of());
        var data=new Input(source.projectName(),source.projectId(),source.ecosystem(),source.sourceReference(),source.analyzedReference(),source.modules(),source.scopes(),source.status(),source.createdAt(),source.finishedAt(),source.graph(),snapshot);
        var summary=service(data).metrics(a.id(),null,null,.1);
        assertEquals(0,summary.fixable());assertEquals(2L,summary.severity().get("unknown"));
    }
    @Test void emptyAvailableResponsesAndFailedOrInapplicableQueriesRemainDistinct() {
        var a=MetricsFixtures.analysis(UUID.randomUUID(),4,true);var source=input(a);
        var queries=Map.of(MetricsFixtures.component("lib-0").purl(),MetricsFixtures.<List<String>>evidence(List.of()),
            MetricsFixtures.component("lib-1").purl(),new Evidence<List<String>>("OSV",MetricsFixtures.TIME,null,EvidenceStatus.ERROR,null,"offline"),
            MetricsFixtures.component("lib-2").purl(),new Evidence<List<String>>("OSV",MetricsFixtures.TIME,null,EvidenceStatus.NO_APLICABLE,null,"not applicable"));
        var snapshot=new VulnerabilitySnapshot(a.vulnerabilitySnapshot().findings(),a.vulnerabilitySnapshot().vulnerabilities(),queries);
        var data=new Input(source.projectName(),source.projectId(),source.ecosystem(),source.sourceReference(),source.analyzedReference(),source.modules(),source.scopes(),source.status(),source.createdAt(),source.finishedAt(),source.graph(),snapshot);
        var coverage=service(data).metrics(a.id(),null,null,.1).sourceCoverage();
        assertEquals(1L,coverage.get("DISPONIBLE"));assertEquals(1L,coverage.get("ERROR"));
        assertEquals(1L,coverage.get("NO_APLICABLE"));assertEquals(1L,coverage.get("MISSING"));
    }
}
