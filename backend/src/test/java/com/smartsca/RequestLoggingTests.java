package com.smartsca;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.smartsca.adapter.inbound.observability.IRequestLoggingFilter;
import jakarta.servlet.ServletException;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import static org.junit.jupiter.api.Assertions.*;

class RequestLoggingTests {
    @Test void correlatesRequestsWithoutTrustingHeadersOrLoggingSecretsAndClearsContextOnFailure() throws Exception {
        Logger logger = (Logger) LoggerFactory.getLogger(IRequestLoggingFilter.class);
        var capture = new ListAppender<ILoggingEvent>();
        capture.start(); logger.addAppender(capture);
        try {
            var filter = new IRequestLoggingFilter();
            var request = new MockHttpServletRequest("POST", "/api/auth/login");
            request.setQueryString("password=secret-canary");
            request.setContent("secret-canary".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            request.addHeader("Authorization", "secret-canary");
            request.addHeader("Cookie", "secret-canary");
            request.addHeader("X-Request-ID", "forged\nsecret-canary");
            var response = new MockHttpServletResponse();
            filter.doFilter(request, response, (input, output) -> {
                assertNotNull(MDC.get("requestId"));
                ((jakarta.servlet.http.HttpServletResponse) output).setStatus(401);
            });
            assertNotNull(UUID.fromString(response.getHeader("X-Request-ID")));
            var event = capture.list.getFirst();
            assertEquals(response.getHeader("X-Request-ID"), event.getMDCPropertyMap().get("requestId"));
            assertTrue(event.getFormattedMessage().contains("status=401"));
            assertFalse(event.getFormattedMessage().contains("secret-canary"));
            assertNull(MDC.get("requestId"));
            var failingRequest = new MockHttpServletRequest("GET", "/api/projects");
            var failingResponse = new MockHttpServletResponse();
            assertThrows(ServletException.class, () -> filter.doFilter(failingRequest, failingResponse,
                (input, output) -> { throw new ServletException("private-canary"); }));
            assertTrue(capture.list.getLast().getFormattedMessage().contains("outcome=unhandled status=unknown"));
            assertFalse(capture.list.getLast().getFormattedMessage().contains("private-canary"));
            assertNull(MDC.get("requestId"));
        } finally { logger.detachAppender(capture); capture.stop(); }
    }
}
