package com.smartsca.application.service;

import java.util.Locale;

import com.smartsca.application.port.inbound.IAccountUseCase;
import com.smartsca.application.port.outbound.IAccountRepository;
import com.smartsca.application.port.outbound.ICurrentUser;
import com.smartsca.application.port.outbound.IPasswordHasher;
import com.smartsca.domain.account.ClsAccount;

/** Registration validates before spending work on a password hash. */
public final class ServicioAccount implements IAccountUseCase {
    private final IAccountRepository accounts;
    private final IPasswordHasher passwords;
    private final ICurrentUser currentUser;
    public ServicioAccount(IAccountRepository accounts, IPasswordHasher passwords, ICurrentUser currentUser) {
        this.accounts = accounts; this.passwords = passwords; this.currentUser = currentUser;
    }
    public static String username(String value) {
        if (value == null || value.length() > 32) throw new IllegalArgumentException("El usuario debe tener entre 3 y 32 caracteres: letras, números, punto, guion o guion bajo.");
        String result = value.strip().toLowerCase(Locale.ROOT);
        if (!result.matches("[a-z0-9][a-z0-9._-]{2,31}")) throw new IllegalArgumentException("El usuario debe tener entre 3 y 32 caracteres: letras, números, punto, guion o guion bajo.");
        return result;
    }
    @Override public ClsAccount register(String username, String password) {
        String normalized = username(username);
        if (password == null || password.length() < 3 || password.length() > 128)
            throw new IllegalArgumentException("Usa una contraseña de entre 3 y 128 caracteres; puedes usar una frase larga.");
        if (password.isBlank() || java.util.Set.of("123456789012345", "1234567890123456", "passwordpassword", "qwertyuiopasdfgh", "abcdefghijklmnop").contains(password.toLowerCase(Locale.ROOT)))
            throw new IllegalArgumentException("Elige una contraseña menos predecible.");
        // Keep the historical label column compatible; new local accounts use their username.
        return accounts.register(normalized, normalized, passwords.hash(password));
    }
    @Override public ClsAccount current() { return accounts.get(currentUser.id()).orElseThrow(); }
}
