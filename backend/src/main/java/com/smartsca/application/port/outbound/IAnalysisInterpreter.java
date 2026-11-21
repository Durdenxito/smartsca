package com.smartsca.application.port.outbound;

import com.smartsca.domain.analysis.AnalysisEvidence;
import com.smartsca.domain.analysis.AnalysisInterpretation;

/** Interprets only the supplied dossier; it does not discover or fetch evidence. */
public interface IAnalysisInterpreter {
    AnalysisInterpretation interpret(AnalysisEvidence evidence);
}
