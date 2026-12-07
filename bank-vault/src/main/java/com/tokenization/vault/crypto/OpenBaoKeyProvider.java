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

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Keys from an OpenBao (or HashiCorp Vault) KV v2 secret at {mount}/data/{path}. Create them once with
 * {@code java -jar bank-vault.jar init-keys} (see {@link #initialize}); it refuses to overwrite an existing secret.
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

    /** The constructor Spring uses (the class has two, so it must be marked). */
    @org.springframework.beans.factory.annotation.Autowired
    public OpenBaoKeyProvider(VaultProperties props) {
        this(props.keys().openbao());
    }

    public OpenBaoKeyProvider(VaultProperties.OpenBao cfg) {
        this.cfg = cfg;
        this.client = client(cfg);
    }

    /** REST client for the KV secret: token (or token file) and, when given, trust only the configured OpenBao CA. */
    static RestClient client(VaultProperties.OpenBao cfg) {
        if (cfg == null || cfg.address() == null || cfg.address().isBlank()) {
            throw new IllegalStateException("vault.keys.openbao.address is required for provider=openbao");
        }
        String token = cfg.token();
        if ((token == null || token.isBlank()) && cfg.tokenFile() != null && !cfg.tokenFile().isBlank()) {
            try {
                token = Files.readString(Path.of(cfg.tokenFile())).trim();
            } catch (IOException e) {
                throw new IllegalStateException("Cannot read vault.keys.openbao.token-file: " + e.getMessage());
            }
        }
        if (token == null || token.isBlank()) {
            throw new IllegalStateException("vault.keys.openbao.token or .token-file is required for provider=openbao");
        }
        Duration timeout = cfg.timeout() == null ? Duration.ofSeconds(5) : cfg.timeout();
        HttpClient.Builder http = HttpClient.newBuilder().connectTimeout(timeout);
        if (cfg.caCert() != null && !cfg.caCert().isBlank()) http.sslContext(trusting(Path.of(cfg.caCert())));
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(http.build());
        factory.setReadTimeout(timeout);
        return RestClient.builder().baseUrl(cfg.address()).requestFactory(factory).defaultHeader("X-Vault-Token", token).build();
    }

    /** A TLS context that trusts exactly the certificates in a PEM file. */
    static SSLContext trusting(Path pem) {
        try (InputStream in = Files.newInputStream(pem)) {
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            int i = 0;
            for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(in)) ks.setCertificateEntry("ca" + i++, c);
            if (i == 0) throw new IllegalStateException("No certificate in vault.keys.openbao.ca-cert " + pem);
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, tmf.getTrustManagers(), null);
            return ctx;
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Cannot read vault.keys.openbao.ca-cert " + pem + ": " + e.getMessage(), e);
        }
    }

    /**
     * Creates the first key version of every PI type, only if the secret does not exist yet (check-and-set 0), so it can
     * never overwrite live keys. The material is generated here and sent straight to OpenBao; it is never printed.
     *
     * @return false when the secret already exists (nothing was changed)
     */
    public static boolean initialize(VaultProperties.OpenBao cfg) {
        Map<String, String> data = new HashMap<>();
        for (PiType type : PiType.values()) {
            data.put(type + ".current", "1");
            data.put(type + ".v1", newKey());
            data.put(type + ".hmac", newKey());
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("options", Map.of("cas", 0));           // 0 = only if the secret does not exist
        body.put("data", data);
        try {
            client(cfg).post().uri("/v1/{mount}/data/{path}", cfg.mount(), cfg.path())
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(body)
                    .retrieve().toBodilessEntity();
            return true;
        } catch (RestClientResponseException e) {
            if (isCasConflict(e)) return false;
            throw e;
        }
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
