package com.smartsca;

import com.smartsca.domain.*;
import com.smartsca.domain.analysis.*;
import com.smartsca.domain.component.*;
import com.smartsca.domain.vulnerability.*;
import java.time.Instant;
import java.util.*;

final class MetricsFixtures {
    static final Instant TIME=Instant.parse("2026-11-20T09:00:00Z");
    static final String CVE="CVE-2026-11111";
    static <T> Evidence<T> evidence(T value) { return new Evidence<>("fixture",TIME,"2026-11-20",EvidenceStatus.DISPONIBLE,value,null); }
    static ClsComponent component(String name) { return new ClsComponent("pkg:maven/demo/"+name+"@1","maven","demo:"+name,"1",Map.of()); }
    static ClsAnalysis analysis(UUID id,int count,boolean snapshot) {
        var root=component("root");var components=new LinkedHashMap<String,ClsComponent>();components.put(root.purl(),root);
        var edges=new LinkedHashSet<DependencyEdge>();var findings=new ArrayList<Finding>();
        for(int i=0;i<count;i++) {
            var component=component("lib-"+i);components.put(component.purl(),component);
            edges.add(new DependencyEdge(root.purl(),component.purl(),new DependencyContext(".","compile","compile")));
            edges.add(new DependencyEdge(root.purl(),component.purl(),new DependencyContext(".","runtime","runtime")));
            findings.add(new Finding(component.purl(),CVE));
            findings.add(new Finding(component.purl(),CVE));
        }
        var cvss=evidence(List.of(new ClsAdvisory.CvssScore("3.1","CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","OSV"),
            new ClsAdvisory.CvssScore("3.0","CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","OSV")));
        var advisory=new ClsAdvisory("OSV-example",Set.of(CVE,"GHSA-example"),"Observed finding","Stored description",
            List.of("https://example.org/advisory"),java.util.stream.IntStream.range(0,count).mapToObj(i -> new ClsAdvisory.AffectedPackage("Maven","demo:lib-"+i,"fixed",List.of("1"),i==0?List.of("2"):List.<String>of(),cvss)).toList(),cvss,"{}");
        var vulnerability=new ClsVulnerability(CVE,Set.of(CVE,"GHSA-example"),Map.of("OSV-example",evidence(advisory)),
            evidence(Map.of(CVE,evidence(new ClsVulnerability.Epss(0,0)))),evidence(Map.of(CVE,evidence(false))));
        var project=new ClsProject("metrics-"+id.toString().substring(0,8),"Metrics project","catalog:fixture","sha:fixture",Set.of("."),Set.of(),"maven");
        return new ClsAnalysis(id,project,AnalysisConfiguration.defaults(),AnalysisStatus.FINALIZADO,"RESULTADOS_DISPONIBLES",TIME,TIME,TIME,
            "test",List.of(),Map.of(),new DependencyGraph(Map.of(".",root.purl()),components,edges),
            snapshot?new VulnerabilitySnapshot(findings,List.of(vulnerability),Map.of()):null,null,null);
    }
}
