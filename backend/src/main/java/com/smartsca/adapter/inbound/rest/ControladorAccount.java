package com.smartsca.adapter.inbound.rest;

import com.smartsca.application.port.inbound.IAccountUseCase;
import com.smartsca.domain.account.ClsAccount;
import org.springframework.security.core.Authentication;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.ResponseEntity;

@RestController @RequestMapping("/api/auth")
public class ControladorAccount {
    private final IAccountUseCase accounts;
    public ControladorAccount(IAccountUseCase accounts) { this.accounts = accounts; }
    public record Registration(String username, String password) {
        @Override public String toString() { return "Registration[credentials=REDACTED]"; }
    }
    public record Session(ClsAccount account, boolean googleAvailable) { }
    public record Csrf(String headerName, String token) { }
    @GetMapping("/csrf") public Csrf csrf(CsrfToken token) { return new Csrf(token.getHeaderName(), token.getToken()); }
    @GetMapping("/me") public Session me(Authentication authentication) {
        // Google aplazado; conservar el campo de disponibilidad sin habilitar el proveedor.
        return new Session(authentication == null || authentication instanceof AnonymousAuthenticationToken ? null : accounts.current(), false);
    }
    @PostMapping(value = "/register", consumes = "application/json") public ResponseEntity<ClsAccount> register(@RequestBody Registration registration) {
        return ResponseEntity.status(201).body(accounts.register(registration.username(), registration.password()));
    }
}
