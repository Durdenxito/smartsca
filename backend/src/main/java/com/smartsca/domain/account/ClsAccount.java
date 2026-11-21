package com.smartsca.domain.account;

import java.time.Instant;
import java.util.UUID;

/** Public account data; credentials and provider tokens never enter this value. */
public record ClsAccount(UUID id, String username, String displayName, String method, Instant createdAt) { }
