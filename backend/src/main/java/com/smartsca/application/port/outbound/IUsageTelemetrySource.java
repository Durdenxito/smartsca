package com.smartsca.application.port.outbound;

import com.smartsca.application.port.inbound.IGetUsageTelemetryUseCase.Snapshot;

public interface IUsageTelemetrySource {
    Snapshot read();
}
