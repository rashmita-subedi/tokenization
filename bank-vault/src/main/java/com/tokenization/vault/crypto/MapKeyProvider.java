package com.tokenization.vault.crypto;

import com.tokenization.vault.domain.PiType;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;

/** Shared logic for providers that expose their key material as a flat string map. */
abstract class MapKeyProvider implements KeyProvider {

    private static final SecureRandom RANDOM = new SecureRandom();

    protected abstract Map<String, String> material();

    @Override
    public int currentVersion(PiType type) {
        return currentVersion(material(), type);
    }

    static int currentVersion(Map<String, String> material, PiType type) {
        String v = material.get(type + ".current");
        if (v == null) throw new IllegalStateException("No current key version for " + type);
        return Integer.parseInt(v.trim());
    }

    @Override
    public SecretKey encryptionKey(PiType type, int version) {
        return decode(material().get(type + ".v" + version), type + ".v" + version);
    }

    @Override
    public SecretKey matchKey(PiType type) {
        return decode(material().get(type + ".hmac"), type + ".hmac");
    }

    @Override
    public void verify() {
        Map<String, String> m = material();
        for (PiType type : PiType.values()) {
            int current = currentVersion(m, type);
            decode(m.get(type + ".v" + current), type + ".v" + current);
            decode(m.get(type + ".hmac"), type + ".hmac");
        }
    }

    /** Never includes key material in a message: only the NAME of the missing or bad entry. */
    private static SecretKey decode(String base64, String name) {
        if (base64 == null) throw new IllegalStateException("Missing key material: " + name);
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(base64.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("Key material is not valid base64: " + name);
        }
        if (raw.length != 32) throw new IllegalStateException("Key material must be 32 bytes: " + name);
        return new SecretKeySpec(raw, "AES");
    }

    protected static String newKey() {
        byte[] k = new byte[32];
        RANDOM.nextBytes(k);
        return Base64.getEncoder().encodeToString(k);
    }
}
