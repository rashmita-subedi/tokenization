package com.tokenization.tokenbroker.keys;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.oprf.P256Oprf;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Dev/test: the OPRF key stored AES-256-GCM encrypted under MASTER_KEY, in the same JSON format as the Node broker
 * ({v, iv, tag, ct} in hex), so an existing data/oprf-key.wrapped.json keeps working. In production the master key
 * must come from KMS/OpenBao.
 */
public class WrappedFileKeyProvider implements KeyProvider {

    private static final Pattern MASTER_HEX = Pattern.compile("[0-9a-fA-F]{64}");
    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper JSON = new ObjectMapper();

    private final Path file;
    private final byte[] master;

    public WrappedFileKeyProvider(Path file, String masterKeyHex) {
        if (masterKeyHex == null || !MASTER_HEX.matcher(masterKeyHex).matches()) {
            throw new IllegalArgumentException("MASTER_KEY must be 64 hex characters (a 256-bit key from your KMS or secret store).");
        }
        this.file = file;
        this.master = HEX.parseHex(masterKeyHex);
    }

    @Override
    public byte[] privateKey() {
        return privateKey(false);
    }

    /** With createIfMissing, creates and stores a new key when (and only when) the file does not exist. */
    public synchronized byte[] privateKey(boolean createIfMissing) {
        try {
            if (Files.exists(file)) return unwrap(JSON.readTree(file.toFile()));
            if (!createIfMissing) {
                throw new IllegalStateException("OPRF key file not found: " + file + ". Run \"java -jar token-broker.jar init-key\" first "
                        + "(a missing key must never be silently replaced: every match token would change).");
            }
            byte[] key = P256Oprf.generatePrivateKey();
            write(key);
            return key;
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read or write the OPRF key file " + file + ": " + e.getMessage(), e);
        }
    }

    /** Stores a given key (for example a key share) in a new file; refuses to overwrite an existing key file. */
    public synchronized void store(byte[] key) {
        if (!P256Oprf.isValidPrivateKey(key)) throw new IllegalArgumentException("Not a valid P-256 private key.");
        if (Files.exists(file)) throw new IllegalStateException(file + " already exists; refusing to overwrite an OPRF key.");
        try {
            write(key);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot write the OPRF key file " + file + ": " + e.getMessage(), e);
        }
    }

    private byte[] unwrap(JsonNode w) {
        byte[] key;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(master, "AES"), new GCMParameterSpec(128, HEX.parseHex(w.path("iv").asText())));
            key = c.doFinal(concat(HEX.parseHex(w.path("ct").asText()), HEX.parseHex(w.path("tag").asText())));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("Cannot unwrap the OPRF key in " + file + " (wrong MASTER_KEY or damaged file).", e);
        }
        if (!P256Oprf.isValidPrivateKey(key)) throw new IllegalStateException("OPRF key in " + file + " is not a valid P-256 private key.");
        return key;
    }

    private void write(byte[] key) throws IOException {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        byte[] sealed;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(master, "AES"), new GCMParameterSpec(128, iv));
            sealed = c.doFinal(key);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        Map<String, Object> w = new LinkedHashMap<>();
        w.put("v", 1);
        w.put("iv", HEX.formatHex(iv));
        w.put("tag", HEX.formatHex(Arrays.copyOfRange(sealed, sealed.length - 16, sealed.length)));
        w.put("ct", HEX.formatHex(Arrays.copyOf(sealed, sealed.length - 16)));
        if (file.toAbsolutePath().getParent() != null) Files.createDirectories(file.toAbsolutePath().getParent());
        Files.writeString(file, JSON.writeValueAsString(w));
        try {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // Windows: rely on the directory ACL
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
