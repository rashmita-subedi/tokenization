package com.tokenization.tokenagent.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenagent.token.PiType;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * bank-vault's HTTP API for tests, in memory, with the same status codes and reason codes as the real vault
 * (VaultController / AdminController): 201/200 store, 409 VALUE_HAS_OTHER_TOKEN / TOKEN_IN_USE, X-Actor required on
 * reveal, purposes checked, per-token batch results, keyset token listing and retoken.
 */
public final class FakeVault implements AutoCloseable {

    public static final String AGENT_KEY = "vault-agent-key-0123456789";
    public static final String ADMIN_KEY = "vault-admin-key-0123456789";

    private record Entry(PiType type, String value) { }

    private final HttpServer server;
    private final ObjectMapper mapper = new ObjectMapper();
    private final SecureRandom random = new SecureRandom();
    private final TreeMap<String, Entry> byToken = new TreeMap<>();
    private final Map<String, String> byValue = new LinkedHashMap<>();   // type|normalized -> token
    private final Map<String, String> globalIds = new LinkedHashMap<>(); // token -> global customer ID
    public final Set<String> purposes = Set.of("CLIENT_RESPONSE", "BACKFILL", "OTP", "SUPPORT_VIEW");
    public final List<String> reveals = new CopyOnWriteArrayList<>();      // "purpose actor token"
    public volatile boolean down;

    public FakeVault() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            try {
                synchronized (this) { handle(ex); }
            } catch (RuntimeException e) {
                reply(ex, 500, Map.of("message", String.valueOf(e)));
            }
        });
        server.start();
    }

    public String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    /** The global customer ID stored with a bank token, or null. */
    public synchronized String globalIdOf(String token) {
        return globalIds.get(token);
    }

    public synchronized int size() {
        return byToken.size();
    }

    /** Stores a value directly, as if an earlier (pre-broker) agent had tokenized it with a bank-local token. */
    public synchronized String preload(PiType type, String value, String token) {
        byToken.put(token, new Entry(type, value));
        byValue.put(type + "|" + type.normalize(value), token);
        return token;
    }

    private void handle(HttpExchange ex) throws IOException {
        if (down) { reply(ex, 503, Map.of("reason", "DOWN")); return; }
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        boolean agent = ("Bearer " + AGENT_KEY).equals(auth), admin = ("Bearer " + ADMIN_KEY).equals(auth);
        if (!agent && !admin) { reply(ex, 401, Map.of("reason", "UNAUTHENTICATED")); return; }
        String path = ex.getRequestURI().getPath();
        boolean adminPath = path.startsWith("/v1/admin/");
        if (adminPath != admin) { reply(ex, 403, Map.of("reason", "ROLE_REQUIRED")); return; }
        JsonNode req = "POST".equals(ex.getRequestMethod()) ? mapper.readTree(ex.getRequestBody().readAllBytes()) : null;
        String actor = ex.getRequestHeaders().getFirst("X-Actor");

        if (path.equals("/v1/lookup")) {
            String t = byValue.get(key(req));
            if (t == null) reply(ex, 404, Map.of("reason", "NOT_STORED"));
            else reply(ex, 200, withGlobal(Map.of("token", t), t));
        } else if (path.equals("/v1/tokens")) {
            PiType type = PiType.valueOf(req.path("type").asText());
            String gid = req.hasNonNull("globalId") ? req.get("globalId").asText() : null;
            String existing = byValue.get(key(req));
            if (gid != null && globalIds.containsValue(gid) && (existing == null || !gid.equals(globalIds.get(existing)))) {
                reply(ex, 409, Map.of("reason", existing != null && globalIds.get(existing) != null ? "VALUE_HAS_OTHER_GLOBAL_ID" : "GLOBAL_ID_IN_USE"));
                return;
            }
            if (existing != null) {
                String had = globalIds.get(existing);
                if (gid != null && had != null && !gid.equals(had)) { reply(ex, 409, Map.of("reason", "VALUE_HAS_OTHER_GLOBAL_ID")); return; }
                if (gid != null) globalIds.put(existing, gid);
                reply(ex, 200, withGlobal(Map.of("token", existing, "created", false), existing));
                return;
            }
            String token;
            do token = "9" + (char) ('6' + random.nextInt(3)) + String.format("%08d", random.nextInt(100_000_000)); while (byToken.containsKey(token));
            preload(type, req.path("value").asText(), token);
            if (gid != null) globalIds.put(token, gid);
            reply(ex, 201, withGlobal(Map.of("token", token, "created", true), token));
        } else if (path.equals("/v1/reveal")) {
            if (actor == null) { reply(ex, 400, Map.of("reason", "X-Actor")); return; }
            String purpose = req.path("purpose").asText();
            if (!purposes.contains(purpose)) { reply(ex, 403, Map.of("reason", "PURPOSE_NOT_ALLOWED", "message", "purpose is not allowed")); return; }
            Entry e = byToken.get(req.path("token").asText());
            reveals.add(purpose + " " + actor + " " + req.path("token").asText());
            if (e == null) reply(ex, 404, Map.of("reason", "TOKEN_NOT_FOUND"));
            else reply(ex, 200, Map.of("token", req.path("token").asText(), "value", e.value()));
        } else if (path.equals("/v1/reveal/batch")) {
            if (actor == null) { reply(ex, 400, Map.of("reason", "X-Actor")); return; }
            String purpose = req.path("purpose").asText();
            List<Map<String, Object>> results = new ArrayList<>();
            for (JsonNode t : req.path("tokens")) {
                Entry e = byToken.get(t.asText());
                reveals.add(purpose + " " + actor + " " + t.asText());
                if (!purposes.contains(purpose)) results.add(Map.of("token", t.asText(), "status", 403));
                else if (e == null) results.add(Map.of("token", t.asText(), "status", 404));
                else results.add(Map.of("token", t.asText(), "status", 200, "value", e.value()));
            }
            reply(ex, 200, Map.of("results", results));
        } else if (path.startsWith("/v1/admin/tokens/")) {
            PiType type = PiType.valueOf(path.substring("/v1/admin/tokens/".length()));
            Map<String, String> q = query(ex.getRequestURI().getRawQuery());
            int limit = Integer.parseInt(q.getOrDefault("limit", "500"));
            List<String> out = new ArrayList<>();
            for (Map.Entry<String, Entry> e : byToken.tailMap(q.getOrDefault("after", ""), false).entrySet()) {
                if (out.size() >= limit) break;
                if (e.getValue().type() == type) out.add(e.getKey());
            }
            reply(ex, 200, Map.of("tokens", out));
        } else {
            reply(ex, 404, Map.of("reason", "NO_SUCH_PATH"));
        }
    }

    private Map<String, Object> withGlobal(Map<String, Object> m, String token) {
        Map<String, Object> out = new LinkedHashMap<>(m);
        if (globalIds.get(token) != null) out.put("globalId", globalIds.get(token));
        return out;
    }

    private static String key(JsonNode req) {
        PiType type = PiType.valueOf(req.path("type").asText());
        return type + "|" + type.normalize(req.path("value").asText());
    }

    private static Map<String, String> query(String raw) {
        Map<String, String> q = new LinkedHashMap<>();
        if (raw != null) for (String p : raw.split("&")) {
            int i = p.indexOf('=');
            q.put(p.substring(0, i), java.net.URLDecoder.decode(p.substring(i + 1), StandardCharsets.UTF_8));
        }
        return q;
    }

    private void reply(HttpExchange ex, int status, Object body) throws IOException {
        byte[] b = mapper.writeValueAsBytes(body);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, b.length);
        ex.getResponseBody().write(b);
        ex.close();
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
