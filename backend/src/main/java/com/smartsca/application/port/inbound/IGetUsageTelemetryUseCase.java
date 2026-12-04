package com.smartsca.application.port.inbound;

import java.time.Instant;
import java.time.LocalDate;
import java.util.*;

/** Aggregate operational data only: no account identities, repository URLs or request payloads. */
public interface IGetUsageTelemetryUseCase {
    record Day(LocalDate date, long analyses, long failed) { }
    record Snapshot(Instant collectedAt, Instant processStartedAt, Map<String, Long> analysesByStatus,
                    Map<String, Long> analysesByEcosystem, Double averageDurationSeconds,
                    List<Day> dailyAnalyses, long requests, long serverErrors, Double averageRequestMs,
                    double heapUsedBytes, double heapMaxBytes) {
        public Snapshot {
            analysesByStatus = Map.copyOf(analysesByStatus);
            analysesByEcosystem = Map.copyOf(analysesByEcosystem);
            dailyAnalyses = List.copyOf(dailyAnalyses);
        }
    }
    final class TelemetryAccessDeniedException extends RuntimeException { }
    Snapshot get();
}
