package com.smartsca;

import com.smartsca.adapter.outbound.IExternalJsonClient;
import com.sun.net.httpserver.HttpServer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.net.*;
import java.time.*;
import java.util.concurrent.atomic.*;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

@Tag("integration")
class ExternalCacheTests {
    @Test void expiresAtTheTtlBoundaryBoundsCapacityAndNeverCachesErrors() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-11-18T00:00:00Z"));
        Clock clock = new Clock() {
            public ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
        var calls = new AtomicInteger();
        var status = new AtomicInteger(200);
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.incrementAndGet(); byte[] body = "{\"ok\":true}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status.get(), body.length);
            exchange.getResponseBody().write(body); exchange.close();
        });
        server.start();
        var registry = new SimpleMeterRegistry();
        try {
            var client = new IExternalJsonClient(true, clock, registry);
            var uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/");
            var first = client.request(uri, null, IExternalJsonClient.deadline());
            now.set(now.get().plusSeconds(899));
            assertEquals(first.collectedAt(), client.request(uri, null, IExternalJsonClient.deadline()).collectedAt());
            assertEquals(1, calls.get());
            now.set(now.get().plusSeconds(1));
            assertNotEquals(first.collectedAt(), client.request(uri, null, IExternalJsonClient.deadline()).collectedAt());
            assertEquals(2, calls.get());
            for (int i = 0; i < 17; i++) client.request(uri.resolve("/?key=" + i), null, IExternalJsonClient.deadline());
            assertEquals(16, registry.get("smartsca.external.cache.entries").gauge().value());
            assertEquals(2, registry.get("smartsca.external.cache.evictions").tag("reason", "capacity").counter().count());
            assertEquals(1, registry.get("smartsca.external.cache.evictions").tag("reason", "expired").counter().count());
            assertEquals(1, registry.get("smartsca.external.cache.requests").tag("result", "hit").counter().count());
            status.set(404);
            URI absent = uri.resolve("/absent");
            long deadline = IExternalJsonClient.deadline();
            assertThrows(IExternalJsonClient.HttpStatusException.class, () -> client.request(absent, null, deadline));
            status.set(200);
            assertNotNull(client.request(absent, null, IExternalJsonClient.deadline()));
            assertEquals(1, registry.get("smartsca.external.requests.errors").counter().count());
        } finally { registry.close(); server.stop(0); }
    }
}
