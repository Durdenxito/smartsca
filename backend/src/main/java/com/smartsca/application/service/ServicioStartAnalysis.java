package com.smartsca.application.service;

import com.smartsca.application.port.inbound.IStartAnalysisUseCase;
import com.smartsca.application.port.outbound.IAnalysisRepository;
import com.smartsca.application.port.outbound.IProjectSource;
import com.smartsca.application.port.outbound.ICurrentUser;
import com.smartsca.domain.analysis.*;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Validates and persists a new queued request without executing Maven. */
public final class ServicioStartAnalysis implements IStartAnalysisUseCase {
    private final IProjectSource projects;
    private final IAnalysisRepository analyses;
    private final String engineVersion;
    private final ICurrentUser user;

    public ServicioStartAnalysis(IProjectSource projects, IAnalysisRepository analyses, String engineVersion, ICurrentUser user) {
        this.projects = projects;
        this.analyses = analyses;
        this.engineVersion = engineVersion;
        this.user = user;
    }

    @Override public List<ClsProject> listProjects() { return projects.listProjects(user.id()); }
    @Override public ClsProject importZip(java.io.InputStream input, String filename, String pomPath) { return projects.importZip(input, filename, pomPath, user.id()); }
    @Override public ClsProject importGit(String url, String pomPath) { return projects.importGit(url, pomPath, user.id()); }

    @Override public UUID start(String projectId, AnalysisConfiguration configuration) {
        var owner = user.id();
        var selected = configuration == null ? projects.defaultConfiguration(projectId, owner) : configuration;
        var project = projects.validate(projectId, selected, owner);
        var analysis = new ClsAnalysis(UUID.randomUUID(), project, selected, AnalysisStatus.EN_COLA,
            "REGISTRADO", Instant.now(), null, null, engineVersion, List.of(), java.util.Map.of(), null, null, null, null);
        analyses.save(analysis, owner);
        return analysis.id();
    }
}
