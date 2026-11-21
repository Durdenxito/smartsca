package com.smartsca.adapter.outbound.persistence;

import com.smartsca.application.port.outbound.IAccountRepository;
import com.smartsca.application.port.inbound.IAccountUseCase.RegistrationUnavailableException;
import com.smartsca.domain.account.ClsAccount;
import jakarta.persistence.EntityManager;
import java.util.Optional;
import java.util.UUID;
import org.springframework.transaction.annotation.Transactional;

public class IJpaAccountRepository implements IAccountRepository {
    private final EntityManager manager;
    public IJpaAccountRepository(EntityManager manager) { this.manager = manager; }
    @Override @Transactional(readOnly = true) public Optional<Credentials> local(String username) {
        return manager.createQuery("select u from ClsAccountEntity u where u.username = :username", ClsAccountEntity.class)
            .setParameter("username", username).getResultList().stream().findFirst().map(u -> new Credentials(u.account(), u.passwordHash));
    }
    @Override @Transactional(readOnly = true) public Optional<ClsAccount> get(UUID id) {
        return Optional.ofNullable(manager.find(ClsAccountEntity.class, id)).map(ClsAccountEntity::account);
    }
    @Override @Transactional public ClsAccount register(String username, String displayName, String passwordHash) {
        UUID id = UUID.randomUUID();
        int inserted = manager.createNativeQuery("""
            insert into user_accounts(id, username, display_name, password_hash, created_at)
            values (:id, :username, :name, :hash, CURRENT_TIMESTAMP) on conflict (username) do nothing
            """).setParameter("id", id).setParameter("username", username).setParameter("name", displayName)
            .setParameter("hash", passwordHash).executeUpdate();
        if (inserted == 0) throw new RegistrationUnavailableException();
        return manager.find(ClsAccountEntity.class, id).account();
    }
    @Override @Transactional public ClsAccount google(String subject, String displayName) {
        if (subject == null || subject.isBlank() || subject.length() > 255) throw new IllegalArgumentException("Identidad de Google no válida.");
        String name = displayName == null || displayName.isBlank() ? "Usuario de Google" : displayName.replaceAll("\\p{Cntrl}", "");
        if (name.isBlank()) name = "Usuario de Google";
        if (name.length() > 80) name = name.substring(0, 80);
        manager.createNativeQuery("""
            insert into user_accounts(id, google_subject, display_name, created_at)
            values (:id, :subject, :name, CURRENT_TIMESTAMP) on conflict (google_subject) do nothing
            """).setParameter("id", UUID.randomUUID()).setParameter("subject", subject).setParameter("name", name).executeUpdate();
        return manager.createQuery("select u from ClsAccountEntity u where u.googleSubject = :subject", ClsAccountEntity.class)
            .setParameter("subject", subject).getSingleResult().account();
    }
}
