package com.smartsca.configuration;

import com.smartsca.adapter.inbound.security.*;
import com.smartsca.adapter.outbound.persistence.IJpaAccountRepository;
import com.smartsca.application.port.inbound.IAccountUseCase;
import com.smartsca.application.port.outbound.*;
import com.smartsca.application.service.ServicioAccount;
import jakarta.persistence.EntityManager;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.*;
import org.springframework.security.crypto.password.*;
/* Google aplazado; restaurar estos imports junto con los bloques OIDC.
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.oauth2.client.registration.*;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
*/
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import tools.jackson.databind.json.JsonMapper;

/** Session and OIDC security use framework protocols; the application receives only a user UUID. */
@Configuration
public class SecurityConfiguration {
    @Bean ICurrentUser currentUser() { return new ISecurityCurrentUser(); }
    @Bean IAccountRepository accounts(EntityManager manager) { return new IJpaAccountRepository(manager); }
    @Bean PasswordEncoder passwordEncoder() {
        var pbkdf2 = new Pbkdf2PasswordEncoder("", 16, 600000, Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA256);
        return new DelegatingPasswordEncoder("pbkdf2-sha256-v1", java.util.Map.of("pbkdf2-sha256-v1", pbkdf2));
    }
    @Bean IAccountUseCase accountUseCase(IAccountRepository accounts, PasswordEncoder encoder, ICurrentUser user) {
        return new ServicioAccount(accounts, encoder::encode, user);
    }
    @Bean UserDetailsService userDetails(IAccountRepository accounts) {
        return username -> {
            String normalized;
            try { normalized = ServicioAccount.username(username); }
            catch (IllegalArgumentException error) { throw new UsernameNotFoundException("Credenciales no válidas."); }
            var credentials = accounts.local(normalized).orElseThrow(() -> new UsernameNotFoundException("Credenciales no válidas."));
            return new AccountPrincipal(credentials.account(), credentials.passwordHash());
        };
    }
    /* Google aplazado por decisión del usuario; no registrar un cliente OAuth hasta retomarlo.
    @Bean @ConditionalOnProperty(name = "smartsca.auth.google.enabled", havingValue = "true")
    ClientRegistrationRepository googleRegistration(@Value("${smartsca.auth.google.client-id:}") String id,
        @Value("${smartsca.auth.google.client-secret:}") String secret, @Value("${smartsca.auth.public-base-url}") String base) {
        var uri = java.net.URI.create(base);
        boolean local = ("localhost".equals(uri.getHost()) || "127.0.0.1".equals(uri.getHost())) && "http".equals(uri.getScheme());
        if (id.isBlank() || secret.isBlank() || (!local && !"https".equals(uri.getScheme())) || uri.getHost() == null
            || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null || !(uri.getPath().isEmpty() || uri.getPath().equals("/")))
            throw new IllegalArgumentException("Configura credenciales Google y un origen público HTTPS (HTTP solo para localhost).");
        String origin = base.endsWith("/") ? base.substring(0, base.length() - 1) : base;
        return new InMemoryClientRegistrationRepository(CommonOAuth2Provider.GOOGLE.getBuilder("google").clientId(id).clientSecret(secret)
            .redirectUri(origin + "/api/login/oauth2/code/google").scope("openid", "profile").build());
    }
    */
    @Bean SecurityFilterChain security(HttpSecurity http,
        /* Google pendiente: ObjectProvider<ClientRegistrationRepository> google, IAccountRepository accounts, */
        IAccountUseCase useCase, JsonMapper json, com.smartsca.adapter.inbound.observability.OperationalTelemetry telemetry, @Value("${smartsca.auth.require-https:false}") boolean requireHttps) throws Exception {
        http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/api/auth/csrf", "/api/auth/me", "/api/auth/register", "/api/auth/login").permitAll()
            // Google pendiente: .requestMatchers("/api/oauth2/**", "/api/login/oauth2/**").permitAll()
            .requestMatchers("/api/telemetry", "/api/telemetry/**").hasRole("TECHNICAL")
            .requestMatchers("/api/**").authenticated()
            .anyRequest().denyAll())
            .requestCache(cache -> cache.disable())
            .headers(headers -> headers.frameOptions(frame -> frame.deny())
                .referrerPolicy(policy -> policy.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.SAME_ORIGIN)))
            .exceptionHandling(errors -> errors
                .authenticationEntryPoint((request, response, error) -> IAuthenticationLimits.problem(response, 401, "Inicia sesión para continuar."))
                .accessDeniedHandler((request, response, error) -> IAuthenticationLimits.problem(response, 403, "La solicitud no está autorizada. Actualiza la página e inténtalo de nuevo.")))
            .formLogin(login -> login.loginProcessingUrl("/api/auth/login")
                .successHandler((request, response, authentication) -> {
                    telemetry.authentication("login_success");
                    response.setContentType("application/json"); response.setCharacterEncoding("UTF-8");
                    response.getWriter().write(json.writeValueAsString(useCase.current()));
                })
                .failureHandler((request, response, error) -> {
                    telemetry.authentication("login_failure");
                    IAuthenticationLimits.problem(response, 401, "Usuario o contraseña incorrectos.");
                }))
            .logout(logout -> logout.logoutUrl("/api/auth/logout").invalidateHttpSession(true).clearAuthentication(true).deleteCookies("SMARTSCA_SESSION")
                .logoutSuccessHandler((request, response, authentication) -> { telemetry.authentication("logout"); response.setContentType("application/json"); response.getWriter().write("{}"); }))
            .addFilterBefore(new IAuthenticationLimits(requireHttps), CsrfFilter.class);
        /* Google aplazado; no instalar filtros OAuth aunque haya credenciales en el entorno.
        if (google.getIfAvailable() != null) {
            var oidc = new OidcUserService();
            http.oauth2Login(login -> login.clientRegistrationRepository(google.getObject())
                .authorizedClientRepository(new org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository())
                .authorizationEndpoint(endpoint -> endpoint.baseUri("/api/oauth2/authorization"))
                .redirectionEndpoint(endpoint -> endpoint.baseUri("/api/login/oauth2/code/*"))
                .userInfoEndpoint(endpoint -> endpoint.oidcUserService(request -> {
                    var verified = oidc.loadUser(request);
                    var account = accounts.google(verified.getSubject(), verified.getFullName());
                    return new GoogleAccountPrincipal(account, verified);
                }))
                .successHandler((request, response, authentication) -> response.sendRedirect("/"))
                .failureHandler((request, response, error) -> response.sendRedirect("/#login?google=error")));
        }
        */
        return http.build();
    }
}
