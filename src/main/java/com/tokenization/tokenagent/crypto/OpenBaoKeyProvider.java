package com.tokenization.tokenagent.crypto;

import com.fasterxml.jackson.databind.JsonNode;
import com.tokenization.tokenagent.config.AgentProperties;
import com.tokenization.tokenagent.token.PiType;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Reads key material from an OpenBao KV v2 secret at {mount}/data/{path}.
 * Seed it once, e.g.:
 *   bao kv put secret/tokenization-agent MOBILE.current=1 MOBILE.v1=$(openssl rand -base64 32) MOBILE.hmac=$(openssl rand -base64 32) ...
 */
@Component
@ConditionalOnExpression("'${agent.vault.mode:embedded}' == 'embedded' and '${agent.keys.provider:local}' == 'openbao'")
public class OpenBaoKeyProvider extends MapKeyProvider {

    private final AgentProperties.OpenBao cfg;
    private final RestClient client;
    private volatile Map<String, String> cache = Map.of();
    private volatile Instant expiresAt = Instant.EPOCH;

    public OpenBaoKeyProvider(AgentProperties props, RestClient.Builder builder) {
        this.cfg = props.keys().openbao();
        this.client = builder.baseUrl(cfg.address()).defaultHeader("X-Vault-Token", cfg.token()).build();
    }

    @Override
    protected Map<String, String> material() {
        if (Instant.now().isAfter(expiresAt)) refresh();
        return cache;
    }

    private synchronized void refresh() {
        if (Instant.now().isBefore(expiresAt)) return;
        JsonNode body = client.get().uri("/v1/{mount}/data/{path}", cfg.mount(), cfg.path())
                .retrieve().body(JsonNode.class);
        Map<String, String> fresh = new HashMap<>();
        if (body != null) body.path("data").path("data").fields()
                .forEachRemaining(e -> fresh.put(e.getKey(), e.getValue().asText()));
        cache = Map.copyOf(fresh);
        expiresAt = Instant.now().plus(cfg.cacheTtl());
    }

    @Override
    public synchronized int rotate(PiType type) {
        Map<String, String> updated = new HashMap<>(material());
        int next = currentVersion(type) + 1;
        updated.put(type + ".v" + next, newKey());
        updated.put(type + ".current", String.valueOf(next));
        client.post().uri("/v1/{mount}/data/{path}", cfg.mount(), cfg.path())
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("data", updated))
                .retrieve().toBodilessEntity();
        expiresAt = Instant.EPOCH;
        return next;
    }
}
