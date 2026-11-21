package com.smartsca.adapter.outbound;

import java.net.URI;
import java.net.http.*;
import java.nio.ByteBuffer;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.Flow;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Fixed provider endpoints, bounded bodies/deadlines, one transient retry and a small TTL cache. */
public final class IExternalJsonClient {
    /** Keeps HTTP absence distinguishable from transport or invalid-response failures. */
    public static final class HttpStatusException extends IllegalArgumentException {
        private final int statusCode;
        private final String location;
        public HttpStatusException(int statusCode) {
            this(statusCode, null);
        }
        public HttpStatusException(int statusCode, String location) {
            super("La fuente respondió HTTP " + statusCode + ".");
            this.statusCode = statusCode;
            this.location = location;
        }
        public int statusCode() { return statusCode; }
        public String location() { return location; }
    }
    public record Response(JsonNode json, Instant collectedAt) {}
    public record Document(byte[] bytes, Instant collectedAt) {
        public Document { bytes = bytes.clone(); }
        @Override public byte[] bytes() { return bytes.clone(); }
        @Override public boolean equals(Object other) {
            if (this == other) return true;
            if (other == null || getClass() != other.getClass()) return false;
            var document = (Document) other;
            return Arrays.equals(bytes, document.bytes)
                && Objects.equals(collectedAt, document.collectedAt);
        }
        @Override public int hashCode() { return 31 * Arrays.hashCode(bytes) + Objects.hashCode(collectedAt); }
        @Override public String toString() {
            return "Document[bytes=" + bytes.length + ", prefix=" + HexFormat.of().formatHex(bytes, 0, Math.min(32, bytes.length))
                + ", collectedAt=" + collectedAt + "]";
        }
    }
    private final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
        .followRedirects(HttpClient.Redirect.NEVER).build();
    private final JsonMapper json = JsonMapper.builder().build();
    private final Map<String, Document> cache = new LinkedHashMap<>();
    private final boolean enabled;
    private final Clock clock;
    private final io.micrometer.core.instrument.MeterRegistry meters;
    public IExternalJsonClient(boolean enabled) {
        this(enabled, Clock.systemUTC(), new io.micrometer.core.instrument.simple.SimpleMeterRegistry());
    }
    public IExternalJsonClient(boolean enabled, Clock clock, io.micrometer.core.instrument.MeterRegistry meters) {
        this.enabled = enabled;
        this.clock = Objects.requireNonNull(clock);
        this.meters = Objects.requireNonNull(meters);
        io.micrometer.core.instrument.Gauge.builder("smartsca.external.cache.entries", this, IExternalJsonClient::cacheSize).register(meters);
    }
    private int cacheSize() { synchronized (cache) { return cache.size(); } }
    public static long deadline() { return System.nanoTime() + Duration.ofSeconds(60).toNanos(); }

    public Response request(URI uri, Object payload, long deadline) {
        var response = document(uri, payload, deadline);
        try {
            var node = json.readTree(response.bytes());
            if (node == null || !node.isObject()) throw new IllegalArgumentException("Respuesta JSON externa inválida.");
            return new Response(node, response.collectedAt());
        } catch (RuntimeException error) {
            synchronized (cache) {
                String key = uri + "\n" + (payload == null ? null : json.writeValueAsString(payload));
                // Evict this response only; a concurrent download may have replaced it.
                if (cache.get(key) == response) {
                    cache.remove(key);
                    meters.counter("smartsca.external.cache.evictions", "reason", "invalid_json").increment();
                }
            }
            throw error;
        }
    }
    public Document document(URI uri, Object payload, long deadline) {
        if (!enabled) throw new IllegalArgumentException("Consulta externa deshabilitada para este entorno.");
        if (!("https".equals(uri.getScheme()) || ("http".equals(uri.getScheme()) && "127.0.0.1".equals(uri.getHost())))
            || uri.getUserInfo() != null) throw new IllegalArgumentException("Endpoint externo no admitido.");
        String body = payload == null ? null : json.writeValueAsString(payload);
        String key = uri + "\n" + body;
        synchronized (cache) {
            var cached = cache.get(key);
            if (cached != null && cached.collectedAt().plusSeconds(900).isAfter(clock.instant())) {
                meters.counter("smartsca.external.cache.requests", "result", "hit").increment();
                return cached;
            }
            if (cached != null) {
                cache.remove(key);
                meters.counter("smartsca.external.cache.evictions", "reason", "expired").increment();
            }
        }
        meters.counter("smartsca.external.cache.requests", "result", "miss").increment();
        Document result;
        try { result = download(uri, body, deadline); }
        catch (RuntimeException failure) {
            meters.counter("smartsca.external.requests.errors").increment();
            throw failure;
        }
        // Up to 16 responses of 8 MiB; evict oldest entries, never reuse errors or expired data.
        synchronized (cache) {
            if (!cache.containsKey(key) && cache.size() >= 16) {
                cache.remove(cache.keySet().iterator().next());
                meters.counter("smartsca.external.cache.evictions", "reason", "capacity").increment();
            }
            cache.put(key, result);
        }
        return result;
    }

    private Document download(URI uri, String body, long deadline) {
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                var response = send(uri, body, deadline);
                int code = response.statusCode();
                if ((code == 429 || code >= 500) && attempt == 0) { Thread.sleep(200); continue; }
                if (code != 200) throw new HttpStatusException(code, response.headers().firstValue("Location").orElse(null));
                return new Document(response.body(), clock.instant());
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                throw new IllegalArgumentException("Consulta externa interrumpida.");
            } catch (ExecutionException | TimeoutException error) {
                if (attempt == 1) throw new IllegalArgumentException("La fuente no respondió a tiempo o excedió los límites.");
            }
        }
        throw new IllegalArgumentException("No se pudo consultar la fuente externa.");
    }

    private HttpResponse<byte[]> send(URI uri, String body, long deadline)
            throws InterruptedException, ExecutionException, TimeoutException {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0 || Thread.currentThread().isInterrupted()) throw new IllegalArgumentException("Se agotó el tiempo de consulta externa.");
        var timeout = Duration.ofNanos(Math.min(remaining, Duration.ofSeconds(10).toNanos()));
        var request = HttpRequest.newBuilder(uri).timeout(timeout).header("Accept", "application/json, application/xml")
            .header("User-Agent", "SmartSCA/0.0.1");
        if (body == null) request.GET();
        else request.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body));
        var future = client.sendAsync(request.build(), ignored -> limitedBody());
        try { return future.get(timeout.toNanos(), TimeUnit.NANOSECONDS); }
        catch (InterruptedException | ExecutionException | TimeoutException error) {
            future.cancel(true);
            throw error;
        }
    }

    private static HttpResponse.BodySubscriber<byte[]> limitedBody() {
        var delegate = HttpResponse.BodySubscribers.ofByteArray();
        return new HttpResponse.BodySubscriber<>() {
            private Flow.Subscription subscription;
            private long bytes;
            @Override public CompletionStage<byte[]> getBody() { return delegate.getBody(); }
            @Override public void onSubscribe(Flow.Subscription value) { subscription = value; delegate.onSubscribe(value); }
            @Override public void onNext(List<ByteBuffer> buffers) {
                for (var buffer : buffers) bytes += buffer.remaining();
                if (bytes > 8 * 1024 * 1024) {
                    subscription.cancel(); delegate.onError(new IllegalArgumentException("Respuesta externa demasiado grande."));
                } else delegate.onNext(buffers);
            }
            @Override public void onError(Throwable error) { delegate.onError(error); }
            @Override public void onComplete() { delegate.onComplete(); }
        };
    }
}
