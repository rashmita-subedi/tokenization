package com.tokenization.tokenagent.crypto;

import com.tokenization.tokenagent.token.PiType;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;

/** Shared logic for providers whose key material is a flat string map. */
abstract class MapKeyProvider implements KeyProvider {

    protected static final SecureRandom RANDOM = new SecureRandom();

    protected abstract Map<String, String> material();

    @Override
    public int currentVersion(PiType type) {
        return Integer.parseInt(required(type + ".current"));
    }

    @Override
    public SecretKey encryptionKey(PiType type, int version) {
        return new SecretKeySpec(Base64.getDecoder().decode(required(type + ".v" + version)), "AES");
    }

    @Override
    public SecretKey matchKey(PiType type) {
        return new SecretKeySpec(Base64.getDecoder().decode(required(type + ".hmac")), "HmacSHA256");
    }

    protected String required(String name) {
        String value = material().get(name);
        if (value == null || value.isBlank())
            throw new IllegalStateException("Key material missing: " + name);
        return value;
    }

    protected static String newKey() {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        return Base64.getEncoder().encodeToString(key);
    }
}
