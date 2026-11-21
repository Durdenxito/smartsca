package com.smartsca.adapter.inbound.job;
import com.smartsca.application.port.inbound.IRunPendingAnalysesUseCase;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;

/** Polls persisted work within the same backend process. */
public class IAnalysisWorker {
    private final IRunPendingAnalysesUseCase useCase;
    private volatile boolean ready;
    private final boolean reconcileEnabled;
    public IAnalysisWorker(IRunPendingAnalysesUseCase useCase) { this(useCase,false); }
    public IAnalysisWorker(IRunPendingAnalysesUseCase useCase, boolean reconcileEnabled) {
        this.useCase = useCase;
        this.reconcileEnabled = reconcileEnabled;
    }
    @EventListener(ApplicationReadyEvent.class) public void recover() { useCase.failInterrupted(); ready = true; }
    @Scheduled(fixedDelayString = "${smartsca.worker.poll-ms:1000}") public void poll() { if (ready) useCase.runPending(4); }
    @Scheduled(fixedDelayString = "${smartsca.records.reconcile-delay-ms:30000}") public void reconcile() {
        if(ready && reconcileEnabled)useCase.reconcileStored(25);
    }
}
