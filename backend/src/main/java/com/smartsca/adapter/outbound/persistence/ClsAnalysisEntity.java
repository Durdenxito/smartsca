package com.smartsca.adapter.outbound.persistence;

import com.smartsca.domain.analysis.ClsAnalysis;
import com.smartsca.domain.analysis.AnalysisStatus;
import jakarta.persistence.*;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** Execution header with separate project, selection and original-document responsibilities. */
@Entity @Table(name="analyses")
public class ClsAnalysisEntity {
    @Id UUID id;
    @Column(name="owner_id") UUID ownerId;
    @Embedded AnalysisProject project;
    @Embedded AnalysisSelection selection;
    @Embedded AnalysisDocuments documents;
    @Enumerated(EnumType.STRING) @Column(nullable=false, length=20) AnalysisStatus status;
    @Column(nullable=false, length=100) String currentStep;
    @Column(nullable=false) Instant createdAt;
    Instant startedAt;
    Instant finishedAt;
    @Column(nullable=false, length=64) String engineVersion;
    @Column(nullable=false, columnDefinition="text[]") String[] diagnostics;
    @JdbcTypeCode(SqlTypes.JSON) @Column(nullable=false, columnDefinition="jsonb") Map<String,String> environmentVersions;

    protected ClsAnalysisEntity() {}
    static ClsAnalysisEntity from(ClsAnalysis value) {
        var entity=new ClsAnalysisEntity();
        entity.id=value.id(); entity.project=new AnalysisProject(value.project());
        entity.selection=new AnalysisSelection(value.configuration()); entity.documents=new AnalysisDocuments(value);
        entity.status=value.status(); entity.currentStep=value.currentStep(); entity.createdAt=value.createdAt();
        entity.startedAt=value.startedAt(); entity.finishedAt=value.finishedAt(); entity.engineVersion=value.engineVersion();
        entity.diagnostics=value.diagnostics().toArray(String[]::new); entity.environmentVersions=value.environmentVersions();
        return entity;
    }
    ClsAnalysis toDomain() {
        var content=documents==null?new AnalysisDocuments():documents;
        return new ClsAnalysis(id,project.toDomain(),selection.toDomain(),status,currentStep,createdAt,startedAt,finishedAt,
            engineVersion,List.copyOf(Arrays.asList(diagnostics)),environmentVersions,content.graph,content.vulnerabilities,
            content.health,content.risk,content.interpretation);
    }
}
