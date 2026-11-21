package com.smartsca.adapter.inbound.security;

import com.smartsca.application.port.outbound.ICurrentUser;
import java.util.UUID;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;

public final class ISecurityCurrentUser implements ICurrentUser {
    @Override public UUID id() {
        var authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.isAuthenticated()) {
            if (authentication.getPrincipal() instanceof AccountPrincipal local) return local.account().id();
            if (authentication.getPrincipal() instanceof GoogleAccountPrincipal google) return google.account().id();
        }
        throw new AuthenticationCredentialsNotFoundException("Inicia sesión para continuar.");
    }
}
