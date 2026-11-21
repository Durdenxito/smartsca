package com.smartsca.application.port.outbound;

import java.util.UUID;

/** Authenticated identity supplied by the inbound adapter, never by request data. */
public interface ICurrentUser {
    UUID id();
}
