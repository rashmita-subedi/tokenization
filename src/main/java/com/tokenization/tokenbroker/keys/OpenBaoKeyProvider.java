package com.tokenization.tokenbroker.keys;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.client.Tls;
import com.tokenization.tokenbroker.config.BrokerProperties;
import com.tokenization.tokenbroker.oprf.P256Oprf;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * OpenBao / Vault KV v2: secret field "oprf_private_key_hex".
 * Provision with: {@code bao kv put <mount>/<path> oprf_private_key_hex=<hex>} (see {@code init-key --print-openbao}).
 *
 * <p>Authentication, in this order: BAO_TOKEN, BAO_TOKEN_FILE (e.g. the sink of an OpenBao agent), or AppRole
 * (BAO_ROLE_ID with BAO_SECRET_ID or BAO_SECRET_ID_FILE; login at auth/approle). Prefer the file or AppRole forms in
 * production so no long-lived token sits in the environment. BAO_CACERT trusts a private CA for BAO_ADDR.
 */
public class OpenBaoKeyProvider implements KeyProvider {

    private static final Pattern HEX_RE = Pattern.compile("([0-9a-fA-F]{2})+");
    private static final ObjectMapper JSON = new ObjectMapper();

    private final String addr;
    private final String mount;
    private final String secretPath;
    private final BrokerProperties.OpenBao settings;
    private final HttpClient http;

    public OpenBaoKeyProvider(String addr, String token, String mount, String secretPath) {
        this(BrokerProperties.OpenBao.withToken(addr, token, mount, secretPath));
    }

    public OpenBaoKeyProvider(BrokerProperties.OpenBao s) {
        boolean hasAuth = has(s.token()) || has(s.tokenFile()) || (has(s.roleId()) && (has(s.secretId()) || has(s.secretIdFile())));
        if (!has(s.addr()) || !hasAuth) {
            throw new IllegalArgumentException("The openbao key provider needs BAO_ADDR and one of: BAO_TOKEN, BAO_TOKEN_FILE, "
                    + "or BAO_ROLE_ID with BAO_SECRET_ID or BAO_SECRET_ID_FILE.");
        }
        this.settings = s;
        this.addr = s.addr().replaceAll("/+$", "");
        this.mount = has(s.mount()) ? s.mount() : "secret";
        this.secretPath = has(s.path()) ? s.path() : "token-broker";
        this.http = Tls.httpClient(has(s.caCert()) ? Tls.trusting(Path.of(s.caCert()), null) : null);
    }

    @Override
    public byte[] privateKey() {
        HttpRequest req = HttpRequest.newBuilder(URI.create(addr + "/v1/" + mount + "/data/" + secretPath))
                .timeout(Duration.ofSeconds(10)).header("X-Vault-Token", vaultToken()).GET().build();
        HttpResponse<byte[]> res = send(req, "reading the OPRF key");
        if (res.statusCode() != 200) throw new IllegalStateException("OpenBao returned " + res.statusCode() + " when reading the OPRF key.");
        String keyHex;
        try {
            keyHex = JSON.readTree(res.body()).path("data").path("data").path("oprf_private_key_hex").asText(null);
        } catch (IOException e) {
            keyHex = null;
        }
        if (keyHex == null || !HEX_RE.matcher(keyHex).matches()) {
            throw new IllegalStateException("OpenBao secret has no valid oprf_private_key_hex field.");
        }
        byte[] key = HexFormat.of().parseHex(keyHex);
        if (!P256Oprf.isValidPrivateKey(key)) throw new IllegalStateException("OpenBao oprf_private_key_hex is not a valid P-256 private key.");
        return key;
    }

    private String vaultToken() {
        if (has(settings.token())) return settings.token();
        if (has(settings.tokenFile())) return readSecretFile(settings.tokenFile(), "BAO_TOKEN_FILE");
        String secretId = has(settings.secretId()) ? settings.secretId() : readSecretFile(settings.secretIdFile(), "BAO_SECRET_ID_FILE");
        Map<String, String> body = new LinkedHashMap<>();
        body.put("role_id", settings.roleId());
        body.put("secret_id", secretId);
        HttpRequest login;
        try {
            login = HttpRequest.newBuilder(URI.create(addr + "/v1/auth/approle/login")).timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(body))).build();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        HttpResponse<byte[]> res = send(login, "logging in with AppRole");
        if (res.statusCode() != 200) throw new IllegalStateException("OpenBao AppRole login returned " + res.statusCode() + ".");
        String token;
        try {
            JsonNode auth = JSON.readTree(res.body()).path("auth");
            token = auth.path("client_token").asText(null);
        } catch (IOException e) {
            token = null;
        }
        if (!has(token)) throw new IllegalStateException("OpenBao AppRole login returned no client_token.");
        return token;
    }

    private HttpResponse<byte[]> send(HttpRequest req, String what) {
        try {
            return http.send(req, HttpResponse.BodyHandlers.ofByteArray());
        } catch (IOException e) {
            throw new IllegalStateException("OpenBao is unreachable when " + what + ": " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while " + what + " from OpenBao.", e);
        }
    }

    private static String readSecretFile(String file, String name) {
        try {
            String v = Files.readString(Path.of(file), StandardCharsets.UTF_8).trim();
            if (v.isEmpty()) throw new IllegalStateException(name + " " + file + " is empty.");
            return v;
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read " + name + " " + file + ": " + e.getMessage(), e);
        }
    }

    private static boolean has(String s) {
        return s != null && !s.isBlank();
    }
}
