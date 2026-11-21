package com.smartsca.application.port.inbound;

import com.smartsca.domain.analysis.AnalysisConfiguration;
import com.smartsca.domain.analysis.ClsProject;
import java.util.List;
import java.util.UUID;
import java.io.InputStream;

/** Catalog and registration operations available to an inbound adapter. */
public interface IStartAnalysisUseCase {
    List<ClsProject> listProjects();
    UUID start(String projectId, AnalysisConfiguration configuration);
    default ClsProject importZip(InputStream input, String filename) { return importZip(input, filename, null); }
    ClsProject importZip(InputStream input, String filename, String pomPath);
    default ClsProject importGit(String url) { return importGit(url, null); }
    ClsProject importGit(String url, String pomPath);
}
