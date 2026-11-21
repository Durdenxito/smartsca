package com.smartsca.application.port.outbound;

import com.smartsca.domain.account.ClsAccount;
import java.util.Optional;
import java.util.UUID;

public interface IAccountRepository {
    record Credentials(ClsAccount account, String passwordHash) {
        @Override public String toString() { return "Credentials[account=" + account.id() + ", passwordHash=REDACTED]"; }
    }
    Optional<Credentials> local(String username);
    Optional<ClsAccount> get(UUID id);
    ClsAccount register(String username, String displayName, String passwordHash);
    /** Called only after Google's OIDC identity has been verified; never links by email. */
    ClsAccount google(String subject, String displayName);
}
