package com.smartsca.adapter.outbound.ai;

import com.smartsca.application.port.outbound.IAnalysisInterpreter;
import com.smartsca.domain.analysis.AnalysisEvidence;
import com.smartsca.domain.analysis.AnalysisInterpretation;

/** Provider integration deliberately deferred. Never fabricates an AI-generated report. */
public final class IUnconfiguredAnalysisInterpreter implements IAnalysisInterpreter {
    @Override public AnalysisInterpretation interpret(AnalysisEvidence evidence) {
        throw new IllegalStateException("El proveedor de IA todavía no está conectado. Las evidencias del análisis están disponibles.");
    }
}
