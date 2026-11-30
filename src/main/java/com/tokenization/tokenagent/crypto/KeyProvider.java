package com.tokenization.tokenagent.crypto;

import com.tokenization.tokenagent.token.PiType;

import javax.crypto.SecretKey;

/**
 * Key store abstraction (OpenBao in production). One AES-256 key per PI type, versioned for rotation,
 * plus one HMAC-SHA256 key per PI type for the match index.
 *
 * Key material layout (same for the local file and the OpenBao secret):
 *   MOBILE.current = 2
 *   MOBILE.v1      = base64(32 bytes)
 *   MOBILE.v2      = base64(32 bytes)
 *   MOBILE.hmac    = base64(32 bytes)
 */
public interface KeyProvider {
    int currentVersion(PiType type);

    SecretKey encryptionKey(PiType type, int version);

    SecretKey matchKey(PiType type);

    /** Adds a new encryption key version and makes it current. Old versions stay for decryption. */
    int rotate(PiType type);
}
