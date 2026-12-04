package com.smartsca.adapter.outbound.persistence;

import com.smartsca.domain.account.ClsAccount;
import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity @Table(name = "user_accounts")
public class ClsAccountEntity {
    @Id UUID id;
    @Column(length = 32) String username;
    @Column(name = "display_name", nullable = false, length = 80) String displayName;
    @Column(name = "password_hash", length = 256) String passwordHash;
    @Column(name = "google_subject", length = 255) String googleSubject;
    @Column(name = "created_at", nullable = false) Instant createdAt;
    @Enumerated(EnumType.STRING) @Column(name = "account_role", nullable = false, length = 16)
    com.smartsca.domain.account.AccountRole role = com.smartsca.domain.account.AccountRole.USER;
    protected ClsAccountEntity() { }
    ClsAccount account() { return new ClsAccount(id, username, displayName, googleSubject == null ? "LOCAL" : "GOOGLE", createdAt, role); }
}
