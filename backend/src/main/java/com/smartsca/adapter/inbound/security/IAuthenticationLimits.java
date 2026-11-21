package com.smartsca.adapter.inbound.security;

import com.smartsca.application.service.ServicioAccount;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.util.HashMap;
import java.util.concurrent.Semaphore;
import org.springframework.web.filter.OncePerRequestFilter;

/** Bounded, local admission control. Never trusts client-supplied forwarding headers. */
public final class IAuthenticationLimits extends OncePerRequestFilter {
    private record Window(long expires, int count) { }
    private final HashMap<String, Window> windows = new HashMap<>();
    private final Semaphore hashing = new Semaphore(2);
    private final boolean requireHttps;
    public IAuthenticationLimits(boolean requireHttps) { this.requireHttps = requireHttps; }
    private synchronized boolean admit(String key, int maximum) {
        long now = System.nanoTime();
        windows.entrySet().removeIf(entry -> entry.getValue().expires() <= now);
        Window previous = windows.get(key);
        if (previous == null && windows.size() >= 4096) return false;
        if (previous != null && previous.count() >= maximum) return false;
        windows.put(key, new Window(previous == null ? now + java.time.Duration.ofMinutes(5).toNanos() : previous.expires(), previous == null ? 1 : previous.count() + 1));
        return true;
    }
    public static void problem(HttpServletResponse response, int status, String detail) throws IOException {
        response.setStatus(status);
        response.setContentType("application/problem+json");
        response.setCharacterEncoding("UTF-8");
        response.setHeader("Cache-Control", "no-store");
        // All messages here are fixed server text, never interpolated request data.
        response.getWriter().write("{\"status\":" + status + ",\"detail\":\"" + detail + "\"}");
    }
    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
        if (requireHttps && !request.isSecure()) { problem(response, 400, "Se requiere una conexión HTTPS."); return; }
        String path = request.getServletPath();
        boolean login = path.equals("/api/auth/login") && request.getMethod().equals("POST");
        boolean registration = path.equals("/api/auth/register") && request.getMethod().equals("POST");
        boolean csrf = path.equals("/api/auth/csrf") && request.getMethod().equals("GET");
        boolean google = path.equals("/api/oauth2/authorization/google");
        if (!login && !registration && !csrf && !google) { chain.doFilter(request, response); return; }
        if (!admit("ip:" + request.getRemoteAddr(), 60)) {
            response.setHeader("Retry-After", "300"); problem(response, 429, "Demasiados intentos. Espera cinco minutos e inténtalo de nuevo."); return;
        }
        if (!login && !registration) { chain.doFilter(request, response); return; }
        if (request.getContentLengthLong() < 0) { problem(response, 411, "La solicitud de autenticación requiere un tamaño conocido."); return; }
        if (request.getContentLengthLong() > 8192) { problem(response, 413, "Solicitud de autenticación demasiado grande."); return; }
        if (request.getQueryString() != null) { problem(response, 400, "No envíes credenciales en la URL."); return; }
        if (login) {
            if (request.getContentType() == null || !request.getContentType().startsWith("application/x-www-form-urlencoded")) {
                problem(response, 415, "Tipo de contenido no admitido para iniciar sesión."); return;
            }
            String username;
            try { username = ServicioAccount.username(request.getParameter("username")); }
            catch (IllegalArgumentException error) { problem(response, 401, "Usuario o contraseña incorrectos."); return; }
            String password = request.getParameter("password");
            if (password == null || password.isEmpty() || password.length() > 128) { problem(response, 401, "Usuario o contraseña incorrectos."); return; }
            if (!admit("user:" + username, 15)) {
                response.setHeader("Retry-After", "300"); problem(response, 429, "Demasiados intentos. Espera cinco minutos e inténtalo de nuevo."); return;
            }
        }
        if (!hashing.tryAcquire()) { response.setHeader("Retry-After", "2"); problem(response, 429, "El acceso está ocupado. Inténtalo de nuevo en unos segundos."); return; }
        try { chain.doFilter(request, response); }
        finally { hashing.release(); }
    }
}
