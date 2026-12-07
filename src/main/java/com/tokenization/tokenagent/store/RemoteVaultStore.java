package com.tokenization.tokenagent.store;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tokenization.tokenagent.config.AgentProperties;
import com.tokenization.tokenagent.config.OutboundTls;
import com.tokenization.tokenagent.token.PiType;
import com.tokenization.tokenagent.token.TokenErrors.RevealDeniedException;
import com.tokenization.tokenagent.token.TokenErrors.TokenInUseException;
import com.tokenization.tokenagent.token.TokenErrors.TokenNotFoundException;
import com.tokenization.tokenagent.token.TokenErrors.UpstreamException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import javax.net.ssl.SSLHandshakeException;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Values in bank-vault (PostgreSQL, keys in the bank's OpenBao, hash-chained audit, purpose limits, erasure).
 * The agent holds no PI and no keys of its own in this mode. Every call carries the agent's API key; reveals carry the
 * actor in X-Actor so the vault's audit says on whose behalf a value was read.
 */
@Component
@ConditionalOnProperty(name = "agent.vault.mode", havingValue = "remote")
public class RemoteVaultStore implements PiStore {

    private static final Logger log = LoggerFactory.getLogger(RemoteVaultStore.class);
    private static final int BATCH = 50;     // the vault's default vault.limits.max-batch

    private final AgentProperties.Vault cfg;
    private final String base;
    private final HttpClient http;
    private final ObjectMapper mapper;

    public RemoteVaultStore(AgentProperties props, ObjectMapper mapper) {
        this.cfg = props.vault();
        if (AgentProperties.isBlank(cfg.url())) throw new IllegalStateException("agent.vault.url (VAULT_URL) is required for agent.vault.mode=remote");
        if (AgentProperties.isBlank(cfg.apiKey())) throw new IllegalStateException("agent.vault.api-key (VAULT_API_KEY) is required for agent.vault.mode=remote");
        OutboundTls.requireSecureUrl("agent.vault.url", cfg.url());
        this.base = cfg.url().replaceAll("/+$", "");
        this.http = HttpClient.newBuilder().sslContext(sslOrDefault(OutboundTls.context(cfg.tls())))
                .connectTimeout(cfg.timeout()).followRedirects(HttpClient.Redirect.NEVER).build();
        this.mapper = mapper;
    }

    private static javax.net.ssl.SSLContext sslOrDefault(javax.net.ssl.SSLContext ssl) {
        try {
            return ssl != null ? ssl : javax.net.ssl.SSLContext.getDefault();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private record Answer(int status, JsonNode body) {
        String reason() { return body.path("reason").asText(""); }
    }

    @Override
    public Optional<String> lookup(PiType type, String value) {
        Answer a = post("/v1/lookup", body("type", type.name(), "value", value), cfg.apiKey(), null);
        if (a.status() == 200) return Optional.of(a.body().path("token").asText());
        if (a.status() == 404) return Optional.empty();
        throw failure("lookup", a);
    }

    @Override
    public StoreResult store(PiType type, String value, String suppliedToken) {
        ObjectNode req = body("type", type.name(), "value", value);
        if (suppliedToken != null) req.put("token", suppliedToken);
        Answer a = post("/v1/tokens", req, cfg.apiKey(), null);
        if (a.status() == 200 || a.status() == 201) return new StoreResult(a.body().path("token").asText(), a.status() == 201);
        if (a.status() == 409 && "VALUE_HAS_OTHER_TOKEN".equals(a.reason())) {
            // stored a moment ago by a concurrent request, or under a bank-local token not yet backfilled: keep that token
            return lookup(type, value).map(t -> new StoreResult(t, false)).orElseThrow(() -> failure("store", a));
        }
        if (a.status() == 409 && "TOKEN_IN_USE".equals(a.reason())) throw new TokenInUseException("token already belongs to another value");
        throw failure("store", a);
    }

    @Override
    public String reveal(String token, String purpose, String actor) {
        Answer a = post("/v1/reveal", body("token", token, "purpose", purpose), cfg.apiKey(), actor);
        return switch (a.status()) {
            case 200 -> a.body().path("value").asText();
            case 404, 410 -> throw new TokenNotFoundException(token);
            case 403, 429 -> throw new RevealDeniedException(a.body().path("message").asText("Reveal refused by the bank vault"));
            default -> throw failure("reveal", a);
        };
    }

    @Override
    public Map<String, String> revealForResponse(Collection<String> tokens, String actor) {
        List<String> all = new ArrayList<>(tokens);
        Map<String, String> out = new HashMap<>();
        for (int i = 0; i < all.size(); i += BATCH) {
            ObjectNode req = mapper.createObjectNode();
            req.putPOJO("tokens", all.subList(i, Math.min(i + BATCH, all.size())));
            req.put("purpose", cfg.responsePurpose());
            Answer a = post("/v1/reveal/batch", req, cfg.apiKey(), actor);
            if (a.status() != 200) throw failure("reveal", a);
            a.body().path("results").forEach(r -> {
                if (r.path("status").asInt() == 200) out.put(r.path("token").asText(), r.path("value").asText());
            });
        }
        return out;
    }

    @Override
    public Map<String, Object> rotate(PiType type, String actor) {
        throw new UnsupportedOperationException("Keys are held by the bank vault: rotate them with its POST /v1/admin/keys/{type}/rotate.");
    }

    @Override
    public List<String> activeTokens(PiType type, String after, int limit) {
        String query = "?limit=" + limit + (after == null ? "" : "&after=" + URLEncoder.encode(after, StandardCharsets.UTF_8));
        Answer a = send(HttpRequest.newBuilder(URI.create(base + "/v1/admin/tokens/" + type.name() + query)).GET(), adminKey(), null);
        if (a.status() != 200) throw failure("list tokens", a);
        List<String> out = new ArrayList<>();
        a.body().path("tokens").forEach(t -> out.add(t.asText()));
        return out;
    }

    @Override
    public String revealForBackfill(String token) {
        return reveal(token, cfg.backfillPurpose(), "backfill");
    }

    @Override
    public boolean retoken(String token, String newToken, String actor) {
        Answer a = post("/v1/admin/retoken", body("token", token, "newToken", newToken), adminKey(), actor);
        if (a.status() == 200) return a.body().path("changed").asBoolean();
        if (a.status() == 409 && "TOKEN_IN_USE".equals(a.reason())) throw new TokenInUseException("newToken already belongs to another value");
        if (a.status() == 404 || a.status() == 410) throw new TokenNotFoundException(token);
        throw failure("retoken", a);
    }

    // ------------------------------------------------------------------ HTTP

    private String adminKey() {
        if (AgentProperties.isBlank(cfg.adminApiKey())) {
            throw new IllegalStateException("agent.vault.admin-api-key (VAULT_ADMIN_API_KEY) is required for the backfill");
        }
        return cfg.adminApiKey();
    }

    private ObjectNode body(String k1, String v1, String k2, String v2) {
        ObjectNode n = mapper.createObjectNode();
        n.put(k1, v1);
        n.put(k2, v2);
        return n;
    }

    private Answer post(String path, JsonNode body, String key, String actor) {
        try {
            return send(HttpRequest.newBuilder(URI.create(base + path))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(mapper.writeValueAsBytes(body))), key, actor);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private Answer send(HttpRequest.Builder req, String key, String actor) {
        req.timeout(cfg.timeout()).header("Authorization", "Bearer " + key).header("Accept", "application/json");
        if (actor != null && !actor.isBlank()) req.header("X-Actor", actor);
        HttpResponse<byte[]> res;
        try {
            res = http.send(req.build(), HttpResponse.BodyHandlers.ofByteArray());
        } catch (SSLHandshakeException e) {
            log.error("TLS handshake with the bank vault failed: {}", e.getMessage());
            throw new UpstreamException(502, "TLS handshake with the bank vault failed.", e);
        } catch (IOException e) {
            log.error("Bank vault unreachable: {}", e.toString());
            throw new UpstreamException(503, "Bank vault is unreachable.", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new UpstreamException(503, "Bank vault is unreachable.", e);
        }
        JsonNode json;
        try {
            json = res.body().length == 0 ? mapper.createObjectNode() : mapper.readTree(res.body());
        } catch (IOException e) {
            json = mapper.createObjectNode();
        }
        return new Answer(res.statusCode(), json);
    }

    /** Anything unexpected: 503 when the vault is overloaded or down, 502 for a configuration fault (bad key, role, ...). */
    private static UpstreamException failure(String op, Answer a) {
        String reason = a.reason().isEmpty() ? String.valueOf(a.status()) : a.reason();
        log.error("Bank vault refused {}: HTTP {} {}", op, a.status(), reason);
        return new UpstreamException(a.status() == 503 || a.status() == 429 ? 503 : 502, "Bank vault refused " + op + " (" + reason + ").");
    }
}
