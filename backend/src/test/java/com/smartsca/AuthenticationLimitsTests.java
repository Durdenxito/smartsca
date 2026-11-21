package com.smartsca;

import com.smartsca.adapter.inbound.security.IAuthenticationLimits;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;
import static org.junit.jupiter.api.Assertions.*;

class AuthenticationLimitsTests {
    private MockHttpServletRequest request(String address) {
        var request = new MockHttpServletRequest("POST", "/api/auth/login");
        request.setServletPath("/api/auth/login"); request.setRemoteAddr(address);
        request.setContentType("application/x-www-form-urlencoded"); request.setContent(new byte[100]);
        request.addParameter("username", "sample"); request.addParameter("password", "long-enough-test-password");
        return request;
    }
    @Test void boundsPasswordWorkAndAttemptsWithoutTrustingForwardedAddresses() throws Exception {
        var filter = new IAuthenticationLimits(false); var admitted = new AtomicInteger();
        for (int i = 0; i < 16; i++) {
            var request = request("127.0.0." + (i + 1)); request.addHeader("X-Forwarded-For", "different-" + i);
            var response = new MockHttpServletResponse(); filter.doFilter(request, response, (input, output) -> admitted.incrementAndGet());
            assertEquals(i < 15 ? 200 : 429, response.getStatus());
        }
        assertEquals(15, admitted.get());
        var oversized = request("127.0.0.2"); oversized.setContent(new byte[8193]);
        var response = new MockHttpServletResponse(); filter.doFilter(oversized, response, (input, output) -> fail()); assertEquals(413, response.getStatus());
        var unknown = new MockHttpServletRequest("POST", "/api/auth/register") { @Override public long getContentLengthLong() { return -1; } };
        unknown.setServletPath("/api/auth/register");
        response = new MockHttpServletResponse(); filter.doFilter(unknown, response, (input, output) -> fail()); assertEquals(411, response.getStatus());
        var query = request("127.0.0.3"); query.setQueryString("password=secret");
        response = new MockHttpServletResponse(); filter.doFilter(query, response, (input, output) -> fail()); assertEquals(400, response.getStatus());
    }
    @Test void admitsOnlyTwoConcurrentAuthenticationRequestsAndReleasesOnFailure() throws Exception {
        var filter = new IAuthenticationLimits(false);
        var entered = new CountDownLatch(2); var release = new CountDownLatch(1);
        try (var threads = Executors.newFixedThreadPool(2)) {
            var jobs = new java.util.ArrayList<Future<?>>();
            for (int i = 0; i < 2; i++) jobs.add(threads.submit(() -> {
                try { filter.doFilter(request("127.0.0.1"), new MockHttpServletResponse(), (input, output) -> { entered.countDown(); try { assertTrue(release.await(5, TimeUnit.SECONDS)); } catch (InterruptedException error) { Thread.currentThread().interrupt(); } }); }
                catch (Exception error) { throw new RuntimeException(error); }
            }));
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                var rejected = new MockHttpServletResponse(); filter.doFilter(request("127.0.0.1"), rejected, (input, output) -> fail());
                assertEquals(429, rejected.getStatus());
            } finally { release.countDown(); }
            for (var job : jobs) job.get(5, TimeUnit.SECONDS);
        }
        assertThrows(jakarta.servlet.ServletException.class, () -> filter.doFilter(request("127.0.0.1"), new MockHttpServletResponse(), (input, output) -> { throw new jakarta.servlet.ServletException("test"); }));
        var admitted = new MockHttpServletResponse(); filter.doFilter(request("127.0.0.1"), admitted, (input, output) -> { }); assertEquals(200, admitted.getStatus());
    }
    @Test void productionRejectsPlainHttp() throws Exception {
        var filter = new IAuthenticationLimits(true); var response = new MockHttpServletResponse();
        filter.doFilter(request("127.0.0.1"), response, (input, output) -> fail()); assertEquals(400, response.getStatus());
    }
}
