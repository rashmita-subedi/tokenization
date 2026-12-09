package com.tokenization.tokenagent.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * A token broker for tests: the REAL OPRF evaluation (P256Oprf.Server from the broker's client library) and a registry
 * of match token -> random global customer ID, so two banks get the same token for the same value exactly as with the real
 * broker. Records every request body, so a test can prove the broker never saw a real value.
 */
public final class FakeBroker implements AutoCloseable {

    public static final String API_KEY = "tbk_test_key_0123456789abcdef";

    private final HttpServer server;
    private final P256Oprf.Server oprf = new P256Oprf.Server(P256Oprf.generatePrivateKey());
    private final Map<String, String> registry = new ConcurrentHashMap<>();
    private final ObjectMapper mapper = new ObjectMapper();
    private final SecureRandom random = new SecureRandom();
    public final List<String> received = new CopyOnWriteArrayList<>();
    public volatile boolean down;

    public FakeBroker() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.start();
    }

    public String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    public int registrySize() {
        return registry.size();
    }

    private void handle(HttpExchange ex) throws IOException {
        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        received.add(body);
        if (down) { reply(ex, 503, "{\"message\":\"down\"}"); return; }
        if (!("Bearer " + API_KEY).equals(ex.getRequestHeaders().getFirst("Authorization"))) { reply(ex, 401, "{}"); return; }
        JsonNode req = mapper.readTree(body);
        switch (ex.getRequestURI().getPath()) {
            case "/oprf/evaluate" -> {
                byte[] evaluation = oprf.blindEvaluate(Base64.getDecoder().decode(req.path("blinded").asText()));
                reply(ex, 200, mapper.writeValueAsString(Map.of("evaluation", Base64.getEncoder().encodeToString(evaluation),
                        "type", req.path("type").asText())));
            }
            case "/token/issue" -> {
                String mt = req.path("matchToken").asText();
                boolean[] created = {false};
                String token = registry.computeIfAbsent(mt, k -> {
                    created[0] = true;
                    return "9" + (char) ('6' + random.nextInt(3)) + String.format("%08d", random.nextInt(100_000_000));
                });
                reply(ex, 200, mapper.writeValueAsString(Map.of("token", token, "created", created[0])));
            }
            default -> reply(ex, 404, "{}");
        }
    }

    private static void reply(HttpExchange ex, int status, String json) throws IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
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
