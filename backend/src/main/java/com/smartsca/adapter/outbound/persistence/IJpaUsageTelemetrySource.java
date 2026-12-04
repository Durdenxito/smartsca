package com.smartsca.adapter.outbound.persistence;

import com.smartsca.application.port.inbound.IGetUsageTelemetryUseCase.*;
import com.smartsca.application.port.outbound.IUsageTelemetrySource;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.persistence.EntityManager;
import java.time.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import org.springframework.transaction.annotation.Transactional;

/** Reads scalar aggregates, never analysis snapshots or account credentials. */
public class IJpaUsageTelemetrySource implements IUsageTelemetrySource {
    private final EntityManager manager;
    private final MeterRegistry meters;
    public IJpaUsageTelemetrySource(EntityManager manager, MeterRegistry meters) { this.manager = manager; this.meters = meters; }

    @Override @Transactional(readOnly = true) public Snapshot read() {
        Instant now = Instant.now();
        LocalDate today = now.atZone(ZoneOffset.UTC).toLocalDate();
        LocalDate first = today.minusDays(29);
        var statuses = new TreeMap<String, Long>();
        var ecosystems = new TreeMap<String, Long>();
        for (Object value : manager.createNativeQuery("select status, count(*) from analyses group by status").getResultList()) {
            Object[] row = (Object[]) value; statuses.put((String) row[0], ((Number) row[1]).longValue());
        }
        for (Object value : manager.createNativeQuery("select project_ecosystem, count(*) from analyses group by project_ecosystem").getResultList()) {
            Object[] row = (Object[]) value; ecosystems.put((String) row[0], ((Number) row[1]).longValue());
        }
        var days = new TreeMap<LocalDate, Day>();
        for (int i = 0; i < 30; i++) { LocalDate day = first.plusDays(i); days.put(day, new Day(day, 0, 0)); }
        for (Object value : manager.createNativeQuery("""
            select cast(created_at at time zone 'UTC' as date), count(*), count(*) filter (where status = 'FALLIDO')
            from analyses where created_at >= :start and created_at < :end
            group by cast(created_at at time zone 'UTC' as date)
            """).setParameter("start", first.atStartOfDay(ZoneOffset.UTC).toInstant())
                .setParameter("end", today.plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant()).getResultList()) {
            Object[] row = (Object[]) value;
            LocalDate date = row[0] instanceof LocalDate d ? d : ((java.sql.Date) row[0]).toLocalDate();
            days.put(date, new Day(date, ((Number) row[1]).longValue(), ((Number) row[2]).longValue()));
        }
        Number duration = (Number) manager.createNativeQuery("""
            select avg(extract(epoch from (finished_at - created_at))) from analyses
            where created_at >= :start and finished_at >= created_at
            and status in ('FINALIZADO', 'COMPLETO', 'PARCIAL', 'FALLIDO')
            """).setParameter("start", first.atStartOfDay(ZoneOffset.UTC).toInstant()).getSingleResult();
        long requests = 0;
        long errors = 0;
        double elapsedMs = 0;
        for (var timer : meters.find("smartsca.api.requests").timers()) {
            requests += timer.count(); elapsedMs += timer.totalTime(TimeUnit.MILLISECONDS);
            if ("server_error".equals(timer.getId().getTag("outcome"))) errors += timer.count();
        }
        var memory = java.lang.management.ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
        return new Snapshot(now, Instant.ofEpochMilli(java.lang.management.ManagementFactory.getRuntimeMXBean().getStartTime()),
            statuses, ecosystems, duration == null ? null : duration.doubleValue(), List.copyOf(days.values()),
            requests, errors, requests == 0 ? null : elapsedMs / requests, memory.getUsed(), memory.getMax());
    }
}
