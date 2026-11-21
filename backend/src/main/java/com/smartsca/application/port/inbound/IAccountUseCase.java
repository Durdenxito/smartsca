package com.smartsca.application.port.inbound;

import com.smartsca.domain.account.ClsAccount;

public interface IAccountUseCase {
    ClsAccount register(String username, String password);
    ClsAccount current();
    final class RegistrationUnavailableException extends IllegalArgumentException {
        public RegistrationUnavailableException() { super("No se pudo registrar la cuenta. Revisa los datos o elige otro nombre de usuario."); }
    }
}
