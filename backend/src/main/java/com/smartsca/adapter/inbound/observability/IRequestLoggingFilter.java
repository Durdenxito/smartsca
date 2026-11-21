package com.smartsca.adapter.inbound.observability;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.web.filter.OncePerRequestFilter;

/** Server-generated correlation; request bodies, URLs, cookies and headers are never logged. */
public final class IRequestLoggingFilter extends OncePerRequestFilter {
    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String requestId = UUID.randomUUID().toString();
        response.setHeader("X-Request-ID", requestId);
        long start = System.nanoTime();
        try (var correlation = MDC.putCloseable("requestId", requestId)) {
            boolean completed = false;
            try { chain.doFilter(request, response); completed = true; }
            finally {
                LoggerFactory.getLogger(IRequestLoggingFilter.class).info(
                    "event=http_request method={} outcome={} status={} duration_ms={}",
                    request.getMethod(), completed ? "completed" : "unhandled",
                    completed || response.isCommitted() ? Integer.toString(response.getStatus()) : "unknown",
                    (System.nanoTime() - start) / 1_000_000);
            }
        }
    }
}
