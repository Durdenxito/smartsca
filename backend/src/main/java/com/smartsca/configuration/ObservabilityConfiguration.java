package com.smartsca.configuration;

import com.smartsca.adapter.inbound.observability.OperationalTelemetry;
import com.smartsca.adapter.inbound.observability.IRequestLoggingFilter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class ObservabilityConfiguration {
    @Bean OperationalTelemetry operationalTelemetry(MeterRegistry registry) { return new OperationalTelemetry(registry); }

    @Bean com.smartsca.application.port.outbound.IUsageTelemetrySource usageTelemetrySource(jakarta.persistence.EntityManager manager, MeterRegistry meters) {
        return new com.smartsca.adapter.outbound.persistence.IJpaUsageTelemetrySource(manager, meters);
    }
    @Bean com.smartsca.application.port.inbound.IGetUsageTelemetryUseCase usageTelemetry(
            com.smartsca.application.port.outbound.IAccountRepository accounts,
            com.smartsca.application.port.outbound.ICurrentUser user,
            com.smartsca.application.port.outbound.IUsageTelemetrySource source) {
        return new com.smartsca.application.service.ServicioUsageTelemetry(accounts, user, source);
    }
    @Bean FilterRegistrationBean<IRequestLoggingFilter> requestLogging(MeterRegistry meters) {
        var registration = new FilterRegistrationBean<>(new IRequestLoggingFilter(meters));
        registration.addUrlPatterns("/api/*");
        registration.setOrder(-110);
        return registration;
    }

    @Bean @Order(0) SecurityFilterChain operationalEndpoints(HttpSecurity http) throws Exception {
        return http.securityMatcher("/actuator/**")
            .authorizeHttpRequests(auth -> auth.requestMatchers("/actuator/health", "/actuator/prometheus").permitAll()
                .anyRequest().denyAll())
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .requestCache(cache -> cache.disable()).build();
    }
}
