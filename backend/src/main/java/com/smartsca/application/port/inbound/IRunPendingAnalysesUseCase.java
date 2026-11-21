package com.smartsca.application.port.inbound;
public interface IRunPendingAnalysesUseCase {
    void runPending(int maxConcurrent);
    void failInterrupted();
    default int reconcileStored(int batchSize) { return 0; }
}
