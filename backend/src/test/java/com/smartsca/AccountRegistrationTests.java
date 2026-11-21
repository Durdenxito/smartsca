package com.smartsca;

import com.smartsca.application.port.outbound.IAccountRepository;
import com.smartsca.application.port.outbound.ICurrentUser;
import com.smartsca.application.port.outbound.IPasswordHasher;
import com.smartsca.application.service.ServicioAccount;
import com.smartsca.domain.account.ClsAccount;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AccountRegistrationTests {
    @Test void registrationUsesOnlyNormalizedUsernameAndPassword() {
        var repository = mock(IAccountRepository.class);
        var passwords = mock(IPasswordHasher.class);
        var account = new ClsAccount(UUID.randomUUID(), "alice.dev", "alice.dev", "LOCAL", Instant.now());
        when(passwords.hash("a private test phrase")).thenReturn("encoded");
        when(repository.register("alice.dev", "alice.dev", "encoded")).thenReturn(account);
        var service = new ServicioAccount(repository, passwords, mock(ICurrentUser.class));

        assertEquals(account, service.register(" Alice.Dev ", "a private test phrase"));
        verify(repository).register("alice.dev", "alice.dev", "encoded");
        verify(passwords).hash("a private test phrase");
    }

    @Test void invalidCredentialsAreRejectedBeforeHashingOrWriting() {
        var repository = mock(IAccountRepository.class);
        var passwords = mock(IPasswordHasher.class);
        var service = new ServicioAccount(repository, passwords, mock(ICurrentUser.class));

        assertThrows(IllegalArgumentException.class, () -> service.register("invalid/name", "valid phrase"));
        assertThrows(IllegalArgumentException.class, () -> service.register("valid-user", "  "));
        assertThrows(IllegalArgumentException.class, () -> service.register("valid-user", null));
        verifyNoInteractions(repository, passwords);
    }
}
