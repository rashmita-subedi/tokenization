package com.tokenization.tokenbroker.broker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.error.ApiException;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Banks allowed to call the broker, from config/banks.json (same format as the Node broker:
 * {"SCB": {"keySha256": "...", "ratePerMinute": 60, "dailyIssueCap": 100000}}). Only key hashes are stored.
 */
public final class BankDirectory {

    public record Bank(String code, byte[] keyHash, int ratePerMinute, long dailyIssueCap) { }

    private static final Pattern BEARER = Pattern.compile("^Bearer (.+)$");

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
                    e.getValue().path("dailyIssueCap").asLong(100_000))));
            return new BankDirectory(out);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read banks file " + file + ": " + e.getMessage(), e);
        }
    }

    /** The bank whose API key is presented. The bank always comes from its key, never from the request body. */
    public Bank authenticate(String authorizationHeader) {
        Matcher m = BEARER.matcher(authorizationHeader == null ? "" : authorizationHeader);
        if (!m.matches()) throw new ApiException(401, "Missing or invalid credentials.");
        byte[] presented = sha256(m.group(1));
        Bank found = null;
        for (Bank b : banks) {
            if (MessageDigest.isEqual(b.keyHash(), presented)) found = b;   // constant time, no early exit
        }
        if (found == null) throw new ApiException(401, "Missing or invalid credentials.");
        return found;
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
