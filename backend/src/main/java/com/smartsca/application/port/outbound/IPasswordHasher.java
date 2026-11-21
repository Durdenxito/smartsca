package com.smartsca.application.port.outbound;

public interface IPasswordHasher {
    String hash(String password);
}
