package com.tokenization.tokenbroker.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.tokenization.tokenbroker.oprf.ThresholdOprf;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The share directory: the public "meta table" of a threshold OPRF key. Every agent and the registry read the same file.
 * It holds <b>no secret</b>: only which bank holds which share index, where its share service is, and the public shares.
 * <pre>
 * { "epoch": 1, "threshold": 2, "groupPublicKey": "03…",
 *   "members": [ { "index": 1, "bank": "SCB", "url": "https://oprf.scb.internal:8096", "publicShare": "02…" }, … ] }
 * </pre>
 * Loading checks that the public shares are consistent with each other and with the group key, so an edited or
 * mixed-up file fails at start-up instead of silently giving customers different tokens.
 */
public record ShareDirectory(int epoch, int threshold, byte[] groupPublicKey, List<Member> members) {

    private static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    private static final HexFormat HEX = HexFormat.of();

    /** One share holder. {@code publicShare} = k_i·G, compressed. */
    public record Member(int index, String bank, String url, byte[] publicShare) { }

    public ShareDirectory {
        members = List.copyOf(members);
        validate(epoch, threshold, groupPublicKey, members);
    }

    /** Fingerprint of the group public key: equal to {@link P256Oprf#fingerprint} of the (never rebuilt) key k. */
    public String fingerprint() {
        return P256Oprf.fingerprintOfPublicKey(groupPublicKey);
    }

    public Optional<Member> member(int index) {
        return members.stream().filter(m -> m.index() == index).findFirst();
    }

    public Optional<Member> member(String bank) {
        return members.stream().filter(m -> m.bank().equalsIgnoreCase(bank)).findFirst();
    }

    /** @throws IllegalArgumentException (with the reason) for a missing, unreadable or inconsistent file */
    public static ShareDirectory load(Path file) {
        if (file == null) throw new IllegalArgumentException("No share directory file given (SHARES_FILE).");
        JsonNode root;
        try {
            root = JSON.readTree(file.toFile());
        } catch (IOException e) {
            throw new IllegalArgumentException("Cannot read the share directory " + file + ": " + e.getMessage(), e);
        }
        try {
            return parse(root);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Share directory " + file + " is invalid: " + e.getMessage(), e);
        }
    }

    public static ShareDirectory parse(JsonNode root) {
        List<Member> members = new ArrayList<>();
        for (JsonNode m : root.path("members")) {
            members.add(new Member(m.path("index").asInt(0), text(m, "bank"), text(m, "url"), hex(m, "publicShare")));
        }
        return new ShareDirectory(root.path("epoch").asInt(0), root.path("threshold").asInt(0), hex(root, "groupPublicKey"), members);
    }

    public void write(Path file) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("epoch", epoch);
        root.put("threshold", threshold);
        root.put("groupPublicKey", HEX.formatHex(groupPublicKey));
        List<Map<String, Object>> ms = new ArrayList<>();
        for (Member m : members) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("index", m.index());
            o.put("bank", m.bank());
            o.put("url", m.url());
            o.put("publicShare", HEX.formatHex(m.publicShare()));
            ms.add(o);
        }
        root.put("members", ms);
        try {
            JSON.writeValue(file.toFile(), root);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void validate(int epoch, int threshold, byte[] group, List<Member> members) {
        if (epoch < 1) throw new IllegalArgumentException("epoch must be 1 or more");
        if (threshold < 2) throw new IllegalArgumentException("threshold must be 2 or more");
        if (members.size() < threshold) {
            throw new IllegalArgumentException(members.size() + " members cannot reach a threshold of " + threshold);
        }
        Set<Integer> indices = new HashSet<>();
        Set<String> banks = new HashSet<>();
        Map<Integer, byte[]> publicShares = new LinkedHashMap<>();
        for (Member m : members) {
            if (m.index() < 1 || m.index() > ThresholdOprf.MAX_SHARES) throw new IllegalArgumentException("member index " + m.index() + " is outside 1.." + ThresholdOprf.MAX_SHARES);
            if (!indices.add(m.index())) throw new IllegalArgumentException("share index " + m.index() + " appears twice");
            if (m.bank() == null || m.bank().isBlank()) throw new IllegalArgumentException("member " + m.index() + " has no bank");
            if (!banks.add(m.bank().toUpperCase(Locale.ROOT))) throw new IllegalArgumentException("bank " + m.bank() + " appears twice");
            checkUrl(m);
            publicShares.put(m.index(), m.publicShare());
        }
        if (!ThresholdOprf.consistent(threshold, publicShares, group)) {
            throw new IllegalArgumentException("the public shares do not fit together with the group public key "
                    + "(a share was changed, or members of two different keys were mixed)");
        }
    }

    private static void checkUrl(Member m) {
        URI uri;
        try {
            uri = URI.create(m.url() == null ? "" : m.url());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("member " + m.bank() + " has an invalid url");
        }
        boolean https = "https".equalsIgnoreCase(uri.getScheme());
        boolean localHttp = "http".equalsIgnoreCase(uri.getScheme()) && Tls.isLoopback(uri);
        if (uri.getHost() == null || !(https || localHttp)) {
            throw new IllegalArgumentException("member " + m.bank() + " url must be https:// (plain http:// only to localhost)");
        }
    }

    private static String text(JsonNode n, String field) {
        return n.path(field).isTextual() ? n.path(field).asText() : null;
    }

    private static byte[] hex(JsonNode n, String field) {
        String v = text(n, field);
        if (v == null) throw new IllegalArgumentException(field + " is missing");
        try {
            return HEX.parseHex(v);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(field + " is not hex");
        }
    }
}
