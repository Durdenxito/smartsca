package com.smartsca;

import com.smartsca.adapter.inbound.security.AccountPrincipal;
import com.smartsca.application.port.outbound.IAccountRepository;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.Callable;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;

/** Real registration/login/CSRF shared by integration tests, including re-login after restart. */
final class AuthenticatedHttp {
    private final String username = "test-" + UUID.randomUUID().toString().replace("-", "").substring(0, 20);
    private final String password = UUID.randomUUID() + " testing password";
    private final HttpClient client = HttpClient.newBuilder().cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL)).build();
    private final JsonMapper json = JsonMapper.builder().build();
    private String connected;
    private boolean registered;
    private UUID owner;
    String base(ConfigurableApplicationContext server) { return "http://127.0.0.1:" + server.getEnvironment().getProperty("local.server.port"); }
    HttpResponse<String> raw(ConfigurableApplicationContext server, String path, String body, String type, boolean csrf) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(base(server) + path));
        if (body == null) request.GET();
        else {
            if (csrf) {
                var token = json.readTree(raw(server, "/api/auth/csrf", null, null, false).body());
                request.header(token.path("headerName").asString(), token.path("token").asString());
            }
            request.header("Content-Type", type).POST(HttpRequest.BodyPublishers.ofString(body));
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
    UUID owner(ConfigurableApplicationContext server) throws Exception { connect(server); return owner; }
    void loginAgain(ConfigurableApplicationContext server) throws Exception { connected = null; connect(server); }
    private void connect(ConfigurableApplicationContext server) throws Exception {
        if (base(server).equals(connected)) return;
        if (!registered) {
            var created = raw(server, "/api/auth/register", json.writeValueAsString(java.util.Map.of("username", username, "password", password)), "application/json", true);
            assertEquals(201, created.statusCode(), created.body()); registered = true;
        }
        var logged = raw(server, "/api/auth/login", "username=" + username + "&password=" + URLEncoder.encode(password, StandardCharsets.UTF_8), "application/x-www-form-urlencoded", true);
        assertEquals(200, logged.statusCode(), logged.body());
        owner = UUID.fromString(json.readTree(logged.body()).path("id").asString());
        connected = base(server);
    }
    HttpResponse<String> call(ConfigurableApplicationContext server, String path, String body) throws Exception {
        connect(server); return raw(server, path, body, "application/json", body != null);
    }
    HttpResponse<String> zip(ConfigurableApplicationContext server, String filename, byte[] bytes) throws Exception {
        connect(server);
        var token = json.readTree(raw(server, "/api/auth/csrf", null, null, false).body());
        return client.send(HttpRequest.newBuilder(URI.create(base(server) + "/api/projects/import/zip?filename=" + URLEncoder.encode(filename, StandardCharsets.UTF_8)))
            .header(token.path("headerName").asString(), token.path("token").asString()).header("Content-Type", "application/zip")
            .POST(HttpRequest.BodyPublishers.ofByteArray(bytes)).build(), HttpResponse.BodyHandlers.ofString());
    }
    <T> T asUser(ConfigurableApplicationContext server, Callable<T> action) throws Exception {
        var account = server.getBean(IAccountRepository.class).get(owner(server)).orElseThrow();
        var previous = SecurityContextHolder.getContext();
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(new AccountPrincipal(account, "erased"), null, java.util.List.of()));
        SecurityContextHolder.setContext(context);
        try { return action.call(); } finally { SecurityContextHolder.setContext(previous); }
    }
}
