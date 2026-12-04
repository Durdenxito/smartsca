package com.smartsca.application.port.inbound;

import com.smartsca.domain.analysis.ClsAnalysis;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Export the saved analysis JSON without rerunning providers. */
public interface IExportAnalysisUseCase {
    /** Null counts mean unknown; zero is reserved for an observed empty result. */
    record Coverage(Integer available, Integer total) {}
    record JsonExport(String schemaVersion, ClsAnalysis analysis, List<String> selectedComponentPurls,
                      Map<String, Coverage> coverage, List<String> sectionsNotObtained, List<String> limitations) {}
    JsonExport downloadJson(UUID analysisId);
}
