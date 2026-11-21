package com.smartsca.adapter.outbound.persistence;

import com.smartsca.application.port.inbound.IGetAnalysisUseCase;
import com.smartsca.application.port.outbound.IAnalysisRepository.InventorySnapshot;
import com.smartsca.domain.analysis.ClsAnalysis;
import jakarta.persistence.EntityManager;
import java.util.Optional;
import java.util.UUID;
import tools.jackson.databind.json.JsonMapper;

/** Reconstruct verified records only, applying ownership before snapshot reconstruction. */
final class StoredAnalysisReader {
    private static final JsonMapper JSON=JsonMapper.builder().build();
    private final EntityManager manager;
    private final boolean enabled;
    StoredAnalysisReader(EntityManager manager, boolean enabled) { this.manager=manager; this.enabled=enabled; }
    private <T> Optional<T> read(UUID id, UUID owner, String expression, Class<T> type) {
        if(!enabled)return Optional.empty();
        // Expressions are private constants below; user input is always bound as a value.
        var query=manager.createNativeQuery("select cast("+expression+" as text) from analyses a "
            +"join analysis_record_state s on s.analysis_id=a.id "
            +"join analysis_project_snapshots p on p.analysis_id=a.id "
            +"join analysis_configurations c on c.analysis_id=a.id "
            +"join analysis_saved_documents d on d.analysis_id=a.id "
            +"where a.id=:id and s.verified and s.record_version=1"+(owner==null?"":" and a.owner_id=:owner"),String.class)
            .setParameter("id",id);
        if(owner!=null)query.setParameter("owner",owner);
        return query.getResultList().stream().findFirst().map(value->JSON.readValue((String)value,type));
    }
    Optional<ClsAnalysis> analysis(UUID id, UUID owner) { return read(id,owner,"sca_analysis_document(a.id)",ClsAnalysis.class); }
    Optional<com.smartsca.application.port.inbound.IGetAnalysisMetricsUseCase.Input> metrics(UUID id, UUID owner) {
        return read(id, owner, "jsonb_build_object('projectName',p.name,'projectId',p.project_id,'ecosystem',p.ecosystem,"
            + "'sourceReference',p.source_reference,'analyzedReference',p.analyzed_reference,'status',a.status,'createdAt',a.created_at,"
            + "'finishedAt',a.finished_at,'modules',(select coalesce(jsonb_agg(x.value order by x.ordinal),'[]'::jsonb) from analysis_selected_modules x where x.analysis_id=a.id),"
            + "'scopes',(select coalesce(jsonb_agg(x.value order by x.ordinal),'[]'::jsonb) from analysis_selected_scopes x where x.analysis_id=a.id),"
            + "'graph',sca_graph_document(a.id),'vulnerabilities',sca_vulnerabilities_document(a.id))",
            com.smartsca.application.port.inbound.IGetAnalysisMetricsUseCase.Input.class);
    }
    Optional<IGetAnalysisUseCase.Resolution> resolution(UUID id, UUID owner) {
        return read(id,owner,"jsonb_build_object('projectName',p.name,'status',a.status,'scopes',"
            +"(select coalesce(jsonb_agg(x.value order by x.ordinal),'[]'::jsonb) from analysis_selected_scopes x where x.analysis_id=a.id),"
            +"'dependencyGraph',sca_graph_document(a.id))",IGetAnalysisUseCase.Resolution.class);
    }
    Optional<IGetAnalysisUseCase.Sources> sources(UUID id, UUID owner) {
        return read(id,owner,"jsonb_build_object('vulnerabilitySnapshot',sca_vulnerabilities_document(a.id),'healthAssessments',d.health_assessments)",IGetAnalysisUseCase.Sources.class);
    }
    Optional<InventorySnapshot> inventory(UUID id, UUID owner) {
        return read(id,owner,"jsonb_build_object('resolution',jsonb_build_object('projectName',p.name,'status',a.status,'scopes',"
            +"(select coalesce(jsonb_agg(x.value order by x.ordinal),'[]'::jsonb) from analysis_selected_scopes x where x.analysis_id=a.id),"
            +"'dependencyGraph',sca_graph_document(a.id)),'healthAssessments',d.health_assessments,'vulnerabilitiesAvailable',s.vulnerabilities_present)",InventorySnapshot.class);
    }
}
