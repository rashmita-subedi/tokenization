package com.tokenization.vault.crypto;

import com.tokenization.vault.config.VaultProperties;
import com.tokenization.vault.domain.PiType;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * AES-256-GCM for the stored value and HMAC-SHA256 for the match index.
 * The GCM additional data binds each ciphertext to its bank, type, key version AND token, so a row copied onto another
 * token (or another bank's vault) fails to decrypt instead of returning someone else's value.
 */
@Service
public class CryptoService {

    public record Encrypted(byte[] iv, byte[] ciphertext, int keyVersion) {}

    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final KeyProvider keys;
    private final String bankCode;
    private final SecureRandom random = new SecureRandom();

    public CryptoService(KeyProvider keys, VaultProperties props) {
        this.keys = keys;
        this.bankCode = props.bankCode();
    }

    public int currentVersion(PiType type) {
        return keys.currentVersion(type);
    }

    public Encrypted encrypt(PiType type, String token, String plaintext) {
        int version = keys.currentVersion(type);
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);                                       // fresh 96-bit IV for every encryption
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, keys.encryptionKey(type, version), new GCMParameterSpec(TAG_BITS, iv));
            c.updateAAD(aad(type, version, token));
            return new Encrypted(iv, c.doFinal(plaintext.getBytes(StandardCharsets.UTF_8)), version);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Encryption failed", e);
        }
    }

    public String decrypt(PiType type, String token, byte[] iv, byte[] ciphertext, int version) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, keys.encryptionKey(type, version), new GCMParameterSpec(TAG_BITS, iv));
            c.updateAAD(aad(type, version, token));
            return new String(c.doFinal(ciphertext), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Decryption failed (wrong key, or the row was altered)", e);
        }
    }

    /** Deterministic: the same normalized value always gives the same match key, so one value has one token. */
    public String matchKey(PiType type, String normalizedValue) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(keys.matchKey(type));
            return HexFormat.of().formatHex(mac.doFinal(normalizedValue.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC failed", e);
        }
    }

    private byte[] aad(PiType type, int version, String token) {
        return (bankCode + "|" + type.name() + "|v" + version + "|" + token).getBytes(StandardCharsets.UTF_8);
    }
}
