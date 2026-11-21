package com.smartsca.adapter.inbound.observability;

import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.LoggerFactory;

/** Operational events contain outcomes, never credentials or account names. */
public final class OperationalTelemetry {
    private final MeterRegistry meters;

    public OperationalTelemetry(MeterRegistry meters) { this.meters = meters; }

    public void authentication(String outcome) {
        meters.counter("smartsca.authentication.events", "outcome", outcome).increment();
        LoggerFactory.getLogger(OperationalTelemetry.class).info("event=authentication outcome={}", outcome);
    }
}
