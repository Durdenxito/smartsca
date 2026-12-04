package com.smartsca.adapter.inbound.security;

import com.smartsca.domain.account.ClsAccount;
import org.springframework.security.core.userdetails.User;

/** Spring erases the password hash after authentication; only public account data remains. */
public final class AccountPrincipal extends User {
    private final ClsAccount account;
    public AccountPrincipal(ClsAccount account, String hash) {
        super(account.username(), hash, java.util.List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_" + account.role().name()))); this.account = account;
    }
    public ClsAccount account() { return account; }
}
