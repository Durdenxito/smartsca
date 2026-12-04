package com.smartsca;

import com.smartsca.application.port.inbound.IGetUsageTelemetryUseCase.*;
import com.smartsca.application.port.outbound.*;
import com.smartsca.application.service.ServicioUsageTelemetry;
import com.smartsca.domain.account.*;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class UsageTelemetryTests {
    @Test void checksPersistedRoleOnEveryReadAndNeverLoadsAggregatesForAnUnauthorizedAccount() {
        UUID id = UUID.randomUUID();
        var accounts = mock(IAccountRepository.class);
        var source = mock(IUsageTelemetrySource.class);
        var service = new ServicioUsageTelemetry(accounts, () -> id, source);
        var account = new ClsAccount(id, "technical", "technical", "LOCAL", Instant.now(), AccountRole.TECHNICAL);
        when(accounts.get(id)).thenReturn(Optional.of(new ClsAccount(id, "normal", "normal", "LOCAL", Instant.now())), Optional.of(account), Optional.empty());
        assertThrows(TelemetryAccessDeniedException.class, service::get);
        verifyNoInteractions(source);
        service.get();
        verify(source).read();
        assertThrows(TelemetryAccessDeniedException.class, service::get);
        verifyNoMoreInteractions(source);
    }
}
