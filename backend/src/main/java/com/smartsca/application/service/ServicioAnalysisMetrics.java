package com.smartsca.application.service;

import com.smartsca.application.port.inbound.IGetAnalysisMetricsUseCase;
import com.smartsca.application.port.outbound.*;
import com.smartsca.domain.*;
import com.smartsca.domain.component.*;
import com.smartsca.domain.vulnerability.*;
import java.time.Instant;
import java.util.*;

/** Deterministic projections of one authorized snapshot, never live provider queries. */
public final class ServicioAnalysisMetrics implements IGetAnalysisMetricsUseCase {
    private final IAnalysisRepository repository;
    private final ICurrentUser user;
    public ServicioAnalysisMetrics(IAnalysisRepository repository, ICurrentUser user) { this.repository=repository; this.user=user; }
    private Input input(UUID id) { return repository.readMetrics(id,user.id()).orElseThrow(() -> new NoSuchElementException("El análisis no existe.")); }
    private static void threshold(Double value) {
        if(value!=null && (!Double.isFinite(value) || value<0 || value>1))throw new IllegalArgumentException("EPSS debe estar entre 0 y 1.");
    }
    private static <T> T available(Evidence<T> evidence) { return evidence!=null && evidence.status()==EvidenceStatus.DISPONIBLE?evidence.value():null; }
    private static Double score(Evidence<List<ClsAdvisory.CvssScore>> evidence) {
        var vectors=available(evidence);Double maximum=null;
        for(var vector:vectors==null?List.<ClsAdvisory.CvssScore>of():vectors)if("3.1".equals(vector.version())) {
            try { double value=CvssBase.score(vector);maximum=maximum==null?value:Math.max(maximum,value); }
            catch(IllegalArgumentException ignored) { /* Invalid vectors remain in the finding evidence. */ }
        }
        return maximum;
    }
    private static String severity(Double score) {
        return score==null?"unknown":score>=9?"critical":score>=7?"high":score>=4?"moderate":score>0?"low":"none";
    }
    private static Set<String> modules(Input input) { return input.graph()==null?input.modules():input.graph().rootsByModule().keySet(); }
    private static boolean declaredPython(Input input) {
        return "pypi".equals(input.ecosystem()) && (input.graph()==null || input.graph().rootsByModule().values().stream()
            .map(input.graph().components()::get).noneMatch(c -> "python-pip-3.12-v1".equals(c.metadata().get("inventoryMethod"))));
    }
    private static Map<String,List<DependencyGraph.Occurrence>> selected(Input input,String module,String scope) {
        if(module!=null && !modules(input).contains(module))throw new IllegalArgumentException("Módulo fuera de la selección guardada.");
        if(scope!=null && !input.scopes().contains(scope))throw new IllegalArgumentException("Scope fuera de la selección guardada.");
        var result=new TreeMap<String,List<DependencyGraph.Occurrence>>();
        if(input.graph()==null)return result;
        var roots=new HashSet<>(input.graph().rootsByModule().values());
        input.graph().contextsByComponent().forEach((purl, contexts) -> {
            if(roots.contains(purl))return;
            var values=contexts.stream().filter(c -> modules(input).contains(c.module()) && input.scopes().contains(c.scope()))
                .filter(c -> module==null || module.equals(c.module())).filter(c -> scope==null || scope.equals(c.scope()))
                .sorted(Comparator.comparing(DependencyGraph.Occurrence::module).thenComparing(DependencyGraph.Occurrence::scope)).toList();
            if(!values.isEmpty())result.put(purl,values);
        });
        return result;
    }
    private static Map<String,ClsVulnerability> vulnerabilities(Input input) {
        var result=new LinkedHashMap<String,ClsVulnerability>();
        if(input.vulnerabilities()!=null)input.vulnerabilities().vulnerabilities().forEach(v -> result.putIfAbsent(v.id(),v));
        return result;
    }
    private static Set<String> cves(ClsVulnerability vulnerability) {
        var ids=new TreeSet<>(vulnerability.aliases());ids.add(vulnerability.id());
        ids.removeIf(id -> !id.matches("CVE-[0-9]{4}-[0-9]{4,}"));return ids;
    }
    private static Boolean kev(ClsVulnerability v,String cve) {
        var values=available(v.kevByCve());return values==null?null:available(values.get(cve));
    }
    private static ClsVulnerability.Epss epss(ClsVulnerability v,String cve) {
        var values=available(v.epssByCve());return values==null?null:available(values.get(cve));
    }
    private static List<FindingItem> items(Input input,Map<String,List<DependencyGraph.Occurrence>> selected) {
        var result=new TreeMap<String,FindingItem>();var vulnerabilities=vulnerabilities(input);
        if(input.graph()==null || input.vulnerabilities()==null)return List.of();
        for(var finding:input.vulnerabilities().findings()) {
            var contexts=selected.get(finding.componentPurl());var v=vulnerabilities.get(finding.vulnerabilityId());
            if(contexts==null || v==null)continue;
            var component=input.graph().components().get(finding.componentPurl());if(component==null)continue;
            Double score=null;String title=v.id();var fixes=new TreeSet<String>();
            for(var entry:new TreeMap<>(v.advisories()).values()) {
                var advisory=available(entry);if(advisory==null)continue;
                if(!advisory.affected().isEmpty() && advisory.affected().stream().noneMatch(a -> PackageEcosystem.matches(component,a.ecosystem(),a.name())))continue;
                if(title.equals(v.id()) && advisory.summary()!=null && !advisory.summary().isBlank())title=advisory.summary();
                var base=score(advisory.cvss());if(base!=null)score=score==null?base:Math.max(score,base);
                for(var affected:advisory.affected())if(PackageEcosystem.matches(component,affected.ecosystem(),affected.name())) {
                    affected.fixedVersions().stream().filter(version -> version!=null && !version.isBlank()).forEach(fixes::add);var local=score(affected.cvss());
                    if(local!=null)score=score==null?local:Math.max(score,local);
                }
            }
            var cves=cves(v);Boolean kev=null;Double probability=null;
            if(!cves.isEmpty() && cves.stream().allMatch(c -> Boolean.FALSE.equals(kev(v,c))))kev=false;
            for(var cve:cves) {
                if(Boolean.TRUE.equals(kev(v,cve)))kev=true;
                var epss=epss(v,cve);if(epss!=null)probability=probability==null?epss.probability():Math.max(probability,epss.probability());
            }
            result.putIfAbsent(finding.componentPurl()+"\u0000"+v.id(),new FindingItem(component,v.id(),title,contexts,score,severity(score),List.copyOf(fixes),cves,kev,probability));
        }
        return List.copyOf(result.values());
    }
    @Override public Summary metrics(UUID id,String module,String scope,double epssThreshold) {
        threshold(epssThreshold);var input=input(id);var selected=selected(input,module,scope);var items=items(input,selected);
        var bins=new LinkedHashMap<String,Long>();for(var key:List.of("critical","high","moderate","low","none","unknown"))bins.put(key,0L);
        items.forEach(item -> bins.compute(item.severity(),(key,count)->count+1));
        int direct=(int)selected.values().stream().filter(cs -> cs.stream().anyMatch(DependencyGraph.Occurrence::direct)).count();
        var vulnerabilities=vulnerabilities(input);var byCve=new TreeMap<String,List<ClsVulnerability>>();
        for(var item:items)for(var cve:item.cves())byCve.computeIfAbsent(cve,k->new ArrayList<>()).add(vulnerabilities.get(item.vulnerabilityId()));
        var signals=new ArrayList<Signal>();
        byCve.forEach((cve,vs) -> {
            Boolean kev=vs.stream().anyMatch(v -> Boolean.TRUE.equals(kev(v,cve)))?Boolean.TRUE:
                vs.stream().allMatch(v -> Boolean.FALSE.equals(kev(v,cve)))?Boolean.FALSE:null;
            Double probability=null;Instant collected=null;
            for(var v:vs) {
                var value=epss(v,cve);
                if(value!=null && (probability==null || value.probability()>probability)) {
                    probability=value.probability();collected=v.epssByCve().value().get(cve).collectedAt();
                }
            }
            signals.add(new Signal(cve,kev,probability,collected));
        });
        boolean graph=input.graph()!=null, snapshot=graph && input.vulnerabilities()!=null;
        Map<String,Long> coverage=null;
        if(snapshot) {
            var counts=new LinkedHashMap<String,Long>();
            for(var state:List.of("DISPONIBLE","ERROR","NO_DISPONIBLE","NO_APLICABLE","MISSING"))counts.put(state,0L);
            for(var purl:selected.keySet()) {
                var evidence=input.vulnerabilities().componentQueries().get(purl);
                counts.compute(evidence==null?"MISSING":evidence.status().name(),(key,count)->count+1);
            }
            coverage=Collections.unmodifiableMap(counts);
        }
        return new Summary(input.projectName(),input.projectId(),input.ecosystem(),input.sourceReference(),input.analyzedReference(),input.status(),input.createdAt(),input.finishedAt(),
            Set.copyOf(modules(input)),input.scopes(),graph?selected.size():null,snapshot?items.size():null,
            snapshot?(int)items.stream().map(i->i.component().purl()).distinct().count():null,
            snapshot?(int)items.stream().filter(i->!i.fixedVersions().isEmpty()).count():null,
            graph && !declaredPython(input)?direct:null,
            graph && !declaredPython(input)?selected.size()-direct:null,snapshot?bins:null,List.copyOf(signals),coverage,epssThreshold);
    }
    @Override public FindingPage findings(UUID id,String module,String scope,String severity,String cve,String component,String search,Boolean fixed,Boolean kev,Double epssMin,int offset) {
        threshold(epssMin);
        if(offset<0 || offset>1000000)throw new IllegalArgumentException("Paginación fuera de límite.");
        if(severity!=null && !Set.of("critical","high","moderate","low","none","unknown").contains(severity))throw new IllegalArgumentException("Severidad inválida.");
        if(search!=null && search.length()>256)throw new IllegalArgumentException("Búsqueda demasiado larga.");
        var input=input(id);var selected=selected(input,module,scope);
        if(input.graph()==null || input.vulnerabilities()==null)throw new IllegalArgumentException("No hay una instantánea de hallazgos guardada para esta ejecución.");
        var all=items(input,selected).stream().filter(i -> severity==null || severity.equals(i.severity()))
            .filter(i -> cve==null || i.cves().contains(cve)).filter(i -> component==null || component.equals(i.component().purl()))
            .filter(i -> fixed==null || fixed==!i.fixedVersions().isEmpty()).filter(i -> kev==null || kev.equals(i.kev()))
            .filter(i -> epssMin==null || (i.epss()!=null && i.epss()>=epssMin))
            .filter(i -> search==null || (i.title()+" "+i.component().name()+" "+i.component().purl()+" "+i.vulnerabilityId()+" "+i.cves()).toLowerCase(Locale.ROOT).contains(search.strip().toLowerCase(Locale.ROOT))).toList();
        return new FindingPage(all.stream().skip(offset).limit(20).toList(),all.size(),offset,offset+20<all.size()?offset+20:null);
    }
    @Override public FindingDetail finding(UUID id,String component,String vulnerability) {
        var input=input(id);var item=items(input,selected(input,null,null)).stream()
            .filter(i -> i.component().purl().equals(component) && i.vulnerabilityId().equals(vulnerability)).findFirst().orElseThrow(NoSuchElementException::new);
        return new FindingDetail(item,vulnerabilities(input).get(vulnerability));
    }
    @Override public DependencyPage dependencies(UUID id,String module,String scope,String search,Boolean direct,Boolean affected,int offset) {
        if(offset<0 || offset>1000000 || (search!=null && search.length()>256))throw new IllegalArgumentException("Filtro fuera de límite.");
        var input=input(id);var selected=selected(input,module,scope);
        if(input.graph()==null)throw new IllegalArgumentException("El inventario todavía no está disponible.");
        if(direct!=null && declaredPython(input))throw new IllegalArgumentException("Esta ejecución Python contiene requisitos declarados, sin resolución transitiva.");
        var found=new HashSet<String>();items(input,selected).forEach(i -> found.add(i.component().purl()));
        var all=selected.entrySet().stream().map(e -> new DependencyItem(input.graph().components().get(e.getKey()),e.getValue(),
                input.vulnerabilities()==null?null:found.contains(e.getKey())))
            .filter(i -> direct==null || direct==i.contexts().stream().anyMatch(DependencyGraph.Occurrence::direct))
            .filter(i -> affected==null || affected.equals(i.affected()))
            .filter(i -> search==null || (i.component().name()+" "+i.component().purl()+" "+i.component().version()).toLowerCase(Locale.ROOT).contains(search.strip().toLowerCase(Locale.ROOT))).toList();
        return new DependencyPage(all.stream().skip(offset).limit(50).toList(),all.size(),offset,offset+50<all.size()?offset+50:null);
    }
}
