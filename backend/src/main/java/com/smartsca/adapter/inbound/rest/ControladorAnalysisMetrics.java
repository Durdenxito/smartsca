package com.smartsca.adapter.inbound.rest;

import com.smartsca.application.port.inbound.IGetAnalysisMetricsUseCase;
import java.util.UUID;
import org.springframework.web.bind.annotation.*;

/** Compact dashboard and paged drilldowns from the same owner-scoped population. */
@RestController @RequestMapping("/api/analyses/{id}")
public class ControladorAnalysisMetrics {
    private final IGetAnalysisMetricsUseCase metrics;
    public ControladorAnalysisMetrics(IGetAnalysisMetricsUseCase metrics) { this.metrics=metrics; }
    @GetMapping("/metrics") public IGetAnalysisMetricsUseCase.Summary metrics(@PathVariable UUID id,
        @RequestParam(required=false) String module,@RequestParam(required=false) String scope,@RequestParam(defaultValue="0.1") double epssThreshold) {
        return metrics.metrics(id,module,scope,epssThreshold);
    }
    @GetMapping("/findings") public IGetAnalysisMetricsUseCase.FindingPage findings(@PathVariable UUID id,
        @RequestParam(required=false) String module,@RequestParam(required=false) String scope,@RequestParam(required=false) String severity,
        @RequestParam(required=false) String cve,@RequestParam(required=false) String component,@RequestParam(required=false) String search,
        @RequestParam(required=false) Boolean fixed,@RequestParam(required=false) Boolean kev,@RequestParam(required=false) Double epssMin,
        @RequestParam(defaultValue="0") int offset) {
        return metrics.findings(id,module,scope,severity,cve,component,search,fixed,kev,epssMin,offset);
    }
    @GetMapping("/finding") public IGetAnalysisMetricsUseCase.FindingDetail finding(@PathVariable UUID id,
        @RequestParam String component,@RequestParam String vulnerability) { return metrics.finding(id,component,vulnerability); }
    @GetMapping("/dependencies") public IGetAnalysisMetricsUseCase.DependencyPage dependencies(@PathVariable UUID id,
        @RequestParam(required=false) String module,@RequestParam(required=false) String scope,@RequestParam(required=false) String search,
        @RequestParam(required=false) Boolean direct,@RequestParam(required=false) Boolean affected,@RequestParam(defaultValue="0") int offset) {
        return metrics.dependencies(id,module,scope,search,direct,affected,offset);
    }
}
