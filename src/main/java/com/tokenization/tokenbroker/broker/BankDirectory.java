package com.tokenization.tokenbroker.broker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.client.Tls;
import com.tokenization.tokenbroker.error.ApiException;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Banks allowed to call the broker, from config/banks.json (same format as the Node broker:
 * {"SCB": {"keySha256": "...", "ratePerMinute": 60, "dailyIssueCap": 100000}}). Only key hashes are stored.
 * Optional "certSha256" pins the bank's mTLS client certificate (SHA-256 of its DER encoding): the API key is then
 * accepted only on a connection presenting that certificate, so a stolen key alone is useless.
 */
public final class BankDirectory {

    /** @param certSha256 pinned client certificate fingerprint, or null when not pinned */
    public record Bank(String code, byte[] keyHash, int ratePerMinute, long dailyIssueCap, byte[] certSha256) {
        public Bank(String code, byte[] keyHash, int ratePerMinute, long dailyIssueCap) {
            this(code, keyHash, ratePerMinute, dailyIssueCap, null);
        }
    }

    private static final Pattern BEARER = Pattern.compile("^Bearer (.+)$");
    private static final Pattern SHA256_HEX = Pattern.compile("[0-9a-f]{64}");

    private final List<Bank> banks;

    public BankDirectory(List<Bank> banks) {
        this.banks = List.copyOf(banks);
    }

    public static BankDirectory load(Path file) {
        if (!Files.exists(file)) {
            throw new IllegalStateException("No banks file at " + file + ". Create one with: java -jar token-broker.jar add-bank <BANKCODE>");
        }
        try {
            JsonNode root = new ObjectMapper().readTree(file.toFile());
            List<Bank> out = new ArrayList<>();
            root.fields().forEachRemaining(e -> out.add(new Bank(e.getKey(),
                    HexFormat.of().parseHex(e.getValue().path("keySha256").asText()),
                    e.getValue().path("ratePerMinute").asInt(60),
                    e.getValue().path("dailyIssueCap").asLong(100_000),
                    certPin(e.getKey(), e.getValue().path("certSha256").asText(null)))));
            return new BankDirectory(out);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read banks file " + file + ": " + e.getMessage(), e);
        }
    }

    /** Accepts "AB:CD:..." or "abcd..."; fails loudly on anything else so a typo can never silently disable a pin. */
    public static byte[] certPin(String bank, String value) {
        if (value == null || value.isBlank()) return null;
        String hex = value.replace(":", "").trim().toLowerCase(Locale.ROOT);
        if (!SHA256_HEX.matcher(hex).matches()) {
            throw new IllegalStateException("Bank " + bank + ": certSha256 must be the SHA-256 fingerprint of its client certificate (64 hex characters).");
        }
        return HexFormat.of().parseHex(hex);
    }

    /** Same as {@link #authenticate(String, X509Certificate[])} on a connection without a client certificate. */
    public Bank authenticate(String authorizationHeader) {
        return authenticate(authorizationHeader, null);
    }

    /**
     * The bank whose API key is presented. The bank always comes from its key, never from the request body.
     * When the bank has a pinned certificate, the connection's client certificate must be exactly that one.
     */
    public Bank authenticate(String authorizationHeader, X509Certificate[] clientCertificates) {
        Matcher m = BEARER.matcher(authorizationHeader == null ? "" : authorizationHeader);
        if (!m.matches()) throw new ApiException(401, "Missing or invalid credentials.");
        byte[] presented = sha256(m.group(1));
        Bank found = null;
        for (Bank b : banks) {
            if (MessageDigest.isEqual(b.keyHash(), presented)) found = b;   // constant time, no early exit
        }
        if (found == null) throw new ApiException(401, "Missing or invalid credentials.");
        if (found.certSha256() != null) {
            byte[] presentedCert = clientCertificates == null || clientCertificates.length == 0 ? null
                    : HexFormat.of().parseHex(Tls.certSha256(clientCertificates[0]));
            if (presentedCert == null || !MessageDigest.isEqual(found.certSha256(), presentedCert)) {
                throw new ApiException(401, "Missing or invalid credentials.");   // same answer: never reveal which part failed
            }
        }
        return found;
    }

    public List<Bank> banks() {
        return banks;
    }

    public List<String> codes() {
        return banks.stream().map(Bank::code).toList();
    }

    public static byte[] sha256(String s) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
