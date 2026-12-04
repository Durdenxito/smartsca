package com.smartsca.domain.account;

import java.time.Instant;
import java.util.UUID;

/** Public account data; credentials and provider tokens never enter this value. */
public record ClsAccount(UUID id, String username, String displayName, String method, Instant createdAt, AccountRole role) {
    public ClsAccount { java.util.Objects.requireNonNull(role); }
    public ClsAccount(UUID id, String username, String displayName, String method, Instant createdAt) {
        this(id, username, displayName, method, createdAt, AccountRole.USER);
    }
}
