package com.smartsca.adapter.outbound.persistence;

import com.smartsca.application.port.outbound.IAnalysisRepository;
import com.smartsca.application.port.inbound.IListAnalysesUseCase;
import com.smartsca.application.port.inbound.IGetAnalysisUseCase;
import com.smartsca.domain.component.DependencyGraph;
import com.smartsca.domain.health.HealthAssessment;
import com.smartsca.domain.vulnerability.VulnerabilitySnapshot;
import java.util.List;
import java.util.Map;
import com.smartsca.domain.analysis.AnalysisConfiguration;
import java.util.Set;
import java.util.Arrays;
import com.smartsca.domain.analysis.ClsAnalysis;
import com.smartsca.domain.analysis.AnalysisArtifact;
import jakarta.persistence.EntityManager;
import java.util.Optional;
import java.util.UUID;
import org.springframework.transaction.annotation.Transactional;
import com.smartsca.domain.analysis.AnalysisStatus;
import java.time.Instant;

/** Transactional persistence adapter; no JPA objects cross its outbound port. */
public class IJpaAnalysisRepository implements IAnalysisRepository {
    private static final String OWNER = "owner";
    private final EntityManager manager;
    private final StoredAnalysisReader records;
    public IJpaAnalysisRepository(EntityManager manager) { this(manager, true); }
    public IJpaAnalysisRepository(EntityManager manager, boolean relationalReads) {
        this.manager = manager;
        this.records = new StoredAnalysisReader(manager, relationalReads);
    }
    private void reconcile(UUID id) {
        try {
            manager.flush();
            manager.createNativeQuery("select sca_reconcile_analysis(:id,true)",Boolean.class).setParameter("id",id).getSingleResult();
        } catch (RuntimeException failure) {
            // Flush now runs before commit; preserve the Spring persistence exception contract.
            var translated=new org.springframework.orm.jpa.vendor.HibernateJpaDialect().translateExceptionIfPossible(failure);
            throw translated==null?failure:translated;
        }
    }
    @Override @Transactional public void save(ClsAnalysis analysis) {
        manager.persist(ClsAnalysisEntity.from(analysis));
        reconcile(analysis.id());
    }
    @Override @Transactional public void save(ClsAnalysis analysis, UUID owner) {
        var entity = ClsAnalysisEntity.from(analysis);
        entity.ownerId = java.util.Objects.requireNonNull(owner);
        manager.persist(entity);
        reconcile(analysis.id());
    }
    @Override @Transactional(readOnly = true) public Optional<ClsAnalysis> get(UUID id) {
        return records.analysis(id,null).or(()->Optional.ofNullable(manager.find(ClsAnalysisEntity.class,id)).map(ClsAnalysisEntity::toDomain));
    }
    @Override @Transactional(readOnly = true) public Optional<ClsAnalysis> get(UUID id, UUID owner) {
        java.util.Objects.requireNonNull(owner);
        return records.analysis(id,owner).or(()->manager.createQuery("select e from ClsAnalysisEntity e where e.id = :id and e.ownerId = :owner", ClsAnalysisEntity.class)
            .setParameter("id", id).setParameter(OWNER, java.util.Objects.requireNonNull(owner))
            .getResultList().stream().findFirst().map(ClsAnalysisEntity::toDomain));
    }
    private Optional<Object[]> row(String query, UUID id, UUID owner) {
        return manager.createQuery(query, Object[].class)
            .setParameter("id", id).setParameter(OWNER, java.util.Objects.requireNonNull(owner)).getResultList().stream().findFirst();
    }
    @Override @Transactional(readOnly = true) @SuppressWarnings("unchecked")
    public Optional<com.smartsca.application.port.inbound.IGetAnalysisMetricsUseCase.Input> readMetrics(UUID id, UUID owner) {
        java.util.Objects.requireNonNull(owner);
        return records.metrics(id, owner).or(() -> row("""
            select e.project.name,e.project.id,e.project.ecosystem,e.project.sourceReference,e.project.analyzedReference,
            e.selection.modules,e.selection.scopes,e.status,e.createdAt,e.finishedAt,e.documents.graph,e.documents.vulnerabilities
            from ClsAnalysisEntity e where e.id=:id and e.ownerId=:owner
            """, id, owner).map(v -> new com.smartsca.application.port.inbound.IGetAnalysisMetricsUseCase.Input(
                (String)v[0],(String)v[1],(String)v[2],(String)v[3],(String)v[4],Set.copyOf(Arrays.asList((String[])v[5])),
                Set.copyOf(Arrays.asList((String[])v[6])),(AnalysisStatus)v[7],(Instant)v[8],(Instant)v[9],(DependencyGraph)v[10],(VulnerabilitySnapshot)v[11])));
    }
    @SuppressWarnings("unchecked")
    @Override @Transactional(readOnly = true) public Optional<IGetAnalysisUseCase.Status> readStatus(UUID id, UUID owner) {
        return row("""
            select
            e.project.name, e.selection.modules, e.selection.profiles, e.selection.scopes, e.selection.environmentId, e.selection.declaredDeployment,
            e.status, e.currentStep, e.createdAt, e.startedAt, e.finishedAt, e.diagnostics, e.environmentVersions,
            e.documents.graph is not null, e.documents.vulnerabilities is not null
            from ClsAnalysisEntity e where e.id = :id and e.ownerId = :owner
            """, id, owner).map(value -> new IGetAnalysisUseCase.Status(id, (String) value[0],
                new AnalysisConfiguration(Set.copyOf(Arrays.asList((String[]) value[1])), Set.copyOf(Arrays.asList((String[]) value[2])),
                    Set.copyOf(Arrays.asList((String[]) value[3])), (String) value[4], (String) value[5]),
                (AnalysisStatus) value[6], (String) value[7], (Instant) value[8], (Instant) value[9], (Instant) value[10],
                List.copyOf(Arrays.asList((String[]) value[11])), (Map<String, String>) value[12], (Boolean) value[13], (Boolean) value[14]));
    }
    @Override @Transactional(readOnly = true) public Optional<IGetAnalysisUseCase.Interpretation> readInterpretation(UUID id, UUID owner) {
        return row("select e.documents.interpretation, e.diagnostics from ClsAnalysisEntity e where e.id = :id and e.ownerId = :owner", id, owner)
            .map(value -> new IGetAnalysisUseCase.Interpretation((com.smartsca.domain.analysis.AnalysisInterpretation) value[0],
                List.copyOf(Arrays.asList((String[]) value[1]))));
    }
    private static IGetAnalysisUseCase.Resolution resolution(Object[] value) {
        return new IGetAnalysisUseCase.Resolution((String) value[0], (AnalysisStatus) value[1],
            Set.copyOf(Arrays.asList((String[]) value[2])), (DependencyGraph) value[3]);
    }
    @Override @Transactional(readOnly = true) public Optional<IGetAnalysisUseCase.Resolution> readResolution(UUID id, UUID owner) {
        java.util.Objects.requireNonNull(owner);
        return records.resolution(id,owner).or(()->row("select e.project.name, e.status, e.selection.scopes, e.documents.graph from ClsAnalysisEntity e where e.id = :id and e.ownerId = :owner", id, owner)
            .map(IJpaAnalysisRepository::resolution));
    }
    @SuppressWarnings("unchecked")
    @Override @Transactional(readOnly = true) public Optional<IGetAnalysisUseCase.Sources> readSources(UUID id, UUID owner) {
        java.util.Objects.requireNonNull(owner);
        return records.sources(id,owner).or(()->row("select e.documents.vulnerabilities, e.documents.health from ClsAnalysisEntity e where e.id = :id and e.ownerId = :owner", id, owner).map(value ->
            new IGetAnalysisUseCase.Sources((VulnerabilitySnapshot) value[0], (Map<String, HealthAssessment>) value[1])));
    }
    @SuppressWarnings("unchecked")
    @Override @Transactional(readOnly = true) public Optional<InventorySnapshot> readInventory(UUID id, UUID owner) {
        java.util.Objects.requireNonNull(owner);
        return records.inventory(id,owner).or(()->row("""
            select e.project.name, e.status, e.selection.scopes, e.documents.graph, e.documents.health, e.documents.vulnerabilities is not null
            from ClsAnalysisEntity e where e.id = :id and e.ownerId = :owner
            """, id, owner)
            .map(value -> new InventorySnapshot(resolution(value), (Map<String, HealthAssessment>) value[4], (Boolean) value[5])));
    }
    @Override @Transactional(readOnly = true) public IListAnalysesUseCase.Page list(UUID owner, String projectId, AnalysisStatus status, int offset) {
        var builder = manager.getCriteriaBuilder();
        var selection = builder.createQuery(Object[].class);
        var entity = selection.from(ClsAnalysisEntity.class);
        var statusField = entity.<AnalysisStatus>get("status");
        selection.select(builder.array(entity.get("id"), entity.get("project").get("id"), entity.get("project").get("name"),
            entity.get("project").get("sourceReference"), entity.get("project").get("analyzedReference"), entity.get("selection").get("modules"), entity.get("selection").get("profiles"),
            entity.get("selection").get("scopes"), entity.get("selection").get("environmentId"), entity.get("selection").get("declaredDeployment"), statusField,
            entity.get("createdAt"), entity.get("startedAt"), entity.get("finishedAt")));
        var predicates = new java.util.ArrayList<jakarta.persistence.criteria.Predicate>();
        predicates.add(builder.equal(entity.get("ownerId"), java.util.Objects.requireNonNull(owner)));
        if (projectId != null) predicates.add(builder.equal(entity.get("project").get("id"), projectId));
        if (status != null) predicates.add(builder.equal(statusField, status));
        selection.where(predicates.toArray(jakarta.persistence.criteria.Predicate[]::new));
        selection.orderBy(builder.desc(entity.get("createdAt")), builder.desc(entity.get("id")));
        var query = manager.createQuery(selection);
        var rows = query.setFirstResult(offset).setMaxResults(IListAnalysesUseCase.PAGE_SIZE + 1).getResultList();
        var items = rows.stream().limit(IListAnalysesUseCase.PAGE_SIZE).map(row ->
            new IListAnalysesUseCase.Entry((UUID) row[0], (String) row[1], (String) row[2], (String) row[3], (String) row[4],
                new AnalysisConfiguration(Set.copyOf(Arrays.asList((String[]) row[5])),
                    Set.copyOf(Arrays.asList((String[]) row[6])), Set.copyOf(Arrays.asList((String[]) row[7])), (String) row[8], (String) row[9]),
                (AnalysisStatus) row[10], (Instant) row[11], (Instant) row[12], (Instant) row[13])).toList();
        boolean more = rows.size() > IListAnalysesUseCase.PAGE_SIZE;
        int next = offset + IListAnalysesUseCase.PAGE_SIZE;
        boolean limited = more && next > IListAnalysesUseCase.MAX_OFFSET;
        return new IListAnalysesUseCase.Page(items, offset, more && !limited ? next : null, limited);
    }
    @Override @Transactional public Optional<ClsAnalysis> claimNextPending() {
        var ids = manager.createNativeQuery("""
            WITH next AS (SELECT id FROM analyses WHERE status = 'EN_COLA' ORDER BY created_at, id
                          FOR UPDATE SKIP LOCKED LIMIT 1)
            UPDATE analyses SET status = 'EN_EJECUCION', current_step = CASE WHEN project_ecosystem = 'pypi' THEN 'LEYENDO_REQUIREMENTS' ELSE 'RESOLVIENDO_MAVEN' END, started_at = CURRENT_TIMESTAMP
            FROM next WHERE analyses.id = next.id RETURNING analyses.id
            """, UUID.class).getResultList();
        manager.clear();
        return ids.isEmpty() ? Optional.empty() : get((UUID)ids.getFirst());
    }
    @Override @Transactional public void updateStep(UUID id, String step) {
        manager.createQuery("update ClsAnalysisEntity set currentStep = :step where id = :id and status = :status")
            .setParameter("step", step).setParameter("id", id).setParameter("status", AnalysisStatus.EN_EJECUCION).executeUpdate();
        manager.clear();
    }
    @Override @Transactional(readOnly = true) public Optional<AnalysisArtifact> readSbom(UUID id) {
        return Optional.ofNullable(manager.find(ClsAnalysisArtifactEntity.class, id)).map(ClsAnalysisArtifactEntity::toDomain);
    }
    @Override @Transactional(readOnly = true) public Optional<AnalysisArtifact> readSbom(UUID id, UUID owner) {
        return manager.createQuery("""
            select a from ClsAnalysisArtifactEntity a where a.analysisId = :id
            and exists (select e.id from ClsAnalysisEntity e where e.id = :id and e.ownerId = :owner)
            """, ClsAnalysisArtifactEntity.class).setParameter("id", id).setParameter(OWNER, java.util.Objects.requireNonNull(owner))
            .getResultList().stream().findFirst().map(ClsAnalysisArtifactEntity::toDomain);
    }
    @Override @Transactional public void finish(ClsAnalysis analysis) { finish(analysis, null); }
    @Override @Transactional public void finish(ClsAnalysis analysis, AnalysisArtifact sbom) {
        var entity = manager.find(ClsAnalysisEntity.class, analysis.id(), jakarta.persistence.LockModeType.PESSIMISTIC_WRITE);
        if (entity == null) throw new IllegalStateException("El trabajo no existe.");
        // A committed write may lose its acknowledgement; retry without replacing an existing terminal result.
        if (entity.status != AnalysisStatus.EN_EJECUCION) {
            if (entity.status == AnalysisStatus.EN_COLA) throw new IllegalStateException("El trabajo todavía no está en ejecución.");
            return;
        }
        entity.status = analysis.status();
        entity.currentStep = analysis.currentStep();
        entity.finishedAt = analysis.finishedAt();
        entity.diagnostics = analysis.diagnostics().toArray(String[]::new);
        entity.environmentVersions = analysis.environmentVersions();
        entity.documents = new AnalysisDocuments(analysis);
        if (sbom != null) manager.persist(ClsAnalysisArtifactEntity.from(analysis.id(), sbom));
        reconcile(analysis.id());
    }
    @Override @Transactional public void failInterrupted() {
        // ponytail: one backend process; add owner leases before running multiple replicas.
        manager.createNativeQuery("""
            UPDATE analyses SET status='FALLIDO', current_step='INTERRUMPIDO', finished_at=CURRENT_TIMESTAMP,
            diagnostics=ARRAY['La ejecución se interrumpió al reiniciar el servidor. Inicia un nuevo análisis.']::text[]
            WHERE status='EN_EJECUCION'
            """).executeUpdate();
        manager.clear();
    }
    @Override @Transactional public int reconcileStored(int batchSize) {
        return ((Number)manager.createNativeQuery("select sca_reconcile_batch(:size)",Integer.class)
            .setParameter("size",batchSize).getSingleResult()).intValue();
    }
}
