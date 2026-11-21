package com.smartsca.adapter.inbound.security;

import com.smartsca.domain.account.ClsAccount;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

public final class GoogleAccountPrincipal extends DefaultOidcUser {
    private final ClsAccount account;
    public GoogleAccountPrincipal(ClsAccount account, OidcUser verified) {
        super(verified.getAuthorities(), verified.getIdToken(), verified.getUserInfo()); this.account = account;
    }
    public ClsAccount account() { return account; }
}
