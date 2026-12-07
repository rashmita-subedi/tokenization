package com.tokenization.vault.crypto;

import com.tokenization.vault.domain.PiType;

import javax.crypto.SecretKey;

/**
 * Where the vault's keys come from. One AES-256 key per PI type, versioned for rotation, plus one HMAC-SHA256 key per
 * type for the match index. Material layout (same in the dev file and in the OpenBao secret):
 * <pre>
 *   MOBILE.current = 2
 *   MOBILE.v1      = base64(32 bytes)
 *   MOBILE.v2      = base64(32 bytes)
 *   MOBILE.hmac    = base64(32 bytes)
 * </pre>
 * Each bank runs its own vault with its own key set, so a leaked key exposes one bank only.
 */
public interface KeyProvider {
    int currentVersion(PiType type);

    SecretKey encryptionKey(PiType type, int version);

    SecretKey matchKey(PiType type);

    /** Adds a new encryption key version and makes it current. Older versions stay, to read old rows. */
    int rotate(PiType type);

    /** Throws if any key the vault needs is missing or malformed. Called at start-up and by the health check. */
    void verify();
}
