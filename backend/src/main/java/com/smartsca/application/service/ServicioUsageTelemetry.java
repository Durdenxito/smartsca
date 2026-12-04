package com.smartsca.application.service;

import com.smartsca.application.port.inbound.IGetUsageTelemetryUseCase;
import com.smartsca.application.port.outbound.*;
import com.smartsca.domain.account.AccountRole;

/** Rechecks persisted authorization on every read, including sessions opened before a revocation. */
public final class ServicioUsageTelemetry implements IGetUsageTelemetryUseCase {
    private final IAccountRepository accounts;
    private final ICurrentUser user;
    private final IUsageTelemetrySource source;

    public ServicioUsageTelemetry(IAccountRepository accounts, ICurrentUser user, IUsageTelemetrySource source) {
        this.accounts = accounts; this.user = user; this.source = source;
    }
    @Override public Snapshot get() {
        if (accounts.get(user.id()).filter(account -> account.role() == AccountRole.TECHNICAL).isEmpty())
            throw new TelemetryAccessDeniedException();
        return source.read();
    }
}
