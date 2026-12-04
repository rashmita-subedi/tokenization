package com.tokenization.vault.crypto;

import com.fasterxml.jackson.databind.JsonNode;
import com.tokenization.vault.config.VaultProperties;
import com.tokenization.vault.domain.PiType;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

import java.net.http.HttpClient;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Keys from an OpenBao (or HashiCorp Vault) KV v2 secret at {mount}/data/{path}. Seed once, for example:
 * <pre>
 *   bao kv put secret/bank-vault MOBILE.current=1 MOBILE.v1=$(openssl rand -base64 32) MOBILE.hmac=$(openssl rand -base64 32) ... (all five types)
 * </pre>
 * Rotation uses check-and-set on the secret's version, so two operators (or two vault instances) rotating at the same
 * time cannot overwrite each other and silently lose a key version.
 */
@Component
@ConditionalOnProperty(name = "vault.keys.provider", havingValue = "openbao")
public class OpenBaoKeyProvider extends MapKeyProvider {

    private static final int ROTATE_ATTEMPTS = 3;

    private record Snapshot(Map<String, String> data, int version) {}

    private final VaultProperties.OpenBao cfg;
    private final RestClient client;
    private volatile Map<String, String> cache = Map.of();
    private volatile Instant expiresAt = Instant.EPOCH;

    public OpenBaoKeyProvider(VaultProperties props) {
        this(props.keys().openbao());
    }

    public OpenBaoKeyProvider(VaultProperties.OpenBao cfg) {
        if (cfg == null || cfg.address() == null || cfg.token() == null || cfg.token().isBlank()) {
            throw new IllegalStateException("vault.keys.openbao.address and .token are required for provider=openbao");
        }
        this.cfg = cfg;
        Duration timeout = cfg.timeout() == null ? Duration.ofSeconds(5) : cfg.timeout();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(timeout).build());
        factory.setReadTimeout(timeout);
        this.client = RestClient.builder().baseUrl(cfg.address()).requestFactory(factory).defaultHeader("X-Vault-Token", cfg.token()).build();
    }

    @Override
    protected Map<String, String> material() {
        if (Instant.now().isAfter(expiresAt)) refresh();
        return cache;
    }

    private synchronized void refresh() {
        if (Instant.now().isBefore(expiresAt)) return;
        cache = Map.copyOf(fetch().data());
        expiresAt = Instant.now().plus(cfg.cacheTtl() == null ? Duration.ofMinutes(5) : cfg.cacheTtl());
    }

    private Snapshot fetch() {
        JsonNode body = client.get().uri("/v1/{mount}/data/{path}", cfg.mount(), cfg.path()).retrieve().body(JsonNode.class);
        Map<String, String> data = new HashMap<>();
        if (body != null) body.path("data").path("data").fields().forEachRemaining(e -> data.put(e.getKey(), e.getValue().asText()));
        return new Snapshot(data, body == null ? 0 : body.path("data").path("metadata").path("version").asInt(0));
    }

    @Override
    public synchronized int rotate(PiType type) {
        for (int attempt = 0; attempt < ROTATE_ATTEMPTS; attempt++) {
            Snapshot s = fetch();                                            // always from the source, never the cache
            Map<String, String> updated = new HashMap<>(s.data());
            int next = currentVersion(s.data(), type) + 1;
            updated.put(type + ".v" + next, newKey());
            updated.put(type + ".current", String.valueOf(next));
            try {
                client.post().uri("/v1/{mount}/data/{path}", cfg.mount(), cfg.path())
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(Map.of("options", Map.of("cas", s.version()), "data", updated))
                        .retrieve().toBodilessEntity();
                cache = Map.copyOf(updated);
                expiresAt = Instant.now().plus(cfg.cacheTtl() == null ? Duration.ofMinutes(5) : cfg.cacheTtl());
                return next;
            } catch (RestClientResponseException e) {
                if (!isCasConflict(e)) throw e;                              // somebody else rotated first: re-read and retry
            }
        }
        throw new IllegalStateException("Key rotation kept conflicting with another writer; try again");
    }

    private static boolean isCasConflict(RestClientResponseException e) {
        return e.getStatusCode().value() == 400 && e.getResponseBodyAsString().contains("check-and-set");
    }
}
