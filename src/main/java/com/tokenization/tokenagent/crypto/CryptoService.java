package com.tokenization.tokenagent.crypto;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import com.tokenization.tokenagent.token.PiType;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.HexFormat;

/** AES-256-GCM for the vault ciphertext, HMAC-SHA256 for the match index. */
@Service
@ConditionalOnProperty(name = "agent.vault.mode", havingValue = "embedded", matchIfMissing = true)
public class CryptoService {

    public record Encrypted(byte[] iv, byte[] ciphertext, int keyVersion) {}

    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final KeyProvider keys;
    private final SecureRandom random = new SecureRandom();

    public CryptoService(KeyProvider keys) {
        this.keys = keys;
    }

    public Encrypted encrypt(PiType type, String plaintext) {
        int version = keys.currentVersion(type);
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, keys.encryptionKey(type, version), new GCMParameterSpec(TAG_BITS, iv));
            c.updateAAD(aad(type, version));
            return new Encrypted(iv, c.doFinal(plaintext.getBytes(StandardCharsets.UTF_8)), version);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Encryption failed", e);
        }
    }

    public String decrypt(PiType type, byte[] iv, byte[] ciphertext, int version) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, keys.encryptionKey(type, version), new GCMParameterSpec(TAG_BITS, iv));
            c.updateAAD(aad(type, version));
            return new String(c.doFinal(ciphertext), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Decryption failed", e);
        }
    }

    /** Deterministic: the same normalized value always gives the same match key (used for dedup + stable tokens). */
    public String matchKey(PiType type, String normalizedValue) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(keys.matchKey(type));
            return HexFormat.of().formatHex(mac.doFinal(normalizedValue.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC failed", e);
        }
    }

    /** Binds ciphertext to its type + key version so rows cannot be swapped between types. */
    private static byte[] aad(PiType type, int version) {
        return (type.name() + ":v" + version).getBytes(StandardCharsets.UTF_8);
    }
}
