package com.smartsca.adapter.inbound.rest;

import com.smartsca.application.port.inbound.IGetUsageTelemetryUseCase;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController @RequestMapping("/api/telemetry")
public class ControladorUsageTelemetry {
    private final IGetUsageTelemetryUseCase telemetry;
    public ControladorUsageTelemetry(IGetUsageTelemetryUseCase telemetry) { this.telemetry = telemetry; }
    @GetMapping public ResponseEntity<IGetUsageTelemetryUseCase.Snapshot> get() {
        return ResponseEntity.ok().cacheControl(org.springframework.http.CacheControl.noStore()).body(telemetry.get());
    }
    @ExceptionHandler(IGetUsageTelemetryUseCase.TelemetryAccessDeniedException.class)
    public ResponseEntity<Void> denied() { return ResponseEntity.status(403).build(); }
}
