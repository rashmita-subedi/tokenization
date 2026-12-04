package com.tokenization.tokenbroker.keys;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.oprf.P256Oprf;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HexFormat;
import java.util.regex.Pattern;

/**
 * OpenBao / Vault KV v2: secret field "oprf_private_key_hex".
 * Provision with: {@code bao kv put <mount>/<path> oprf_private_key_hex=<hex>} (see {@code init-key --print-openbao}).
 */
public class OpenBaoKeyProvider implements KeyProvider {

    private static final Pattern HEX_RE = Pattern.compile("([0-9a-fA-F]{2})+");

    private final String addr;
    private final String token;
    private final String mount;
    private final String secretPath;
    private final HttpClient http;

    public OpenBaoKeyProvider(String addr, String token, String mount, String secretPath) {
        if (addr == null || addr.isBlank() || token == null || token.isBlank()) {
            throw new IllegalArgumentException("BAO_ADDR and BAO_TOKEN are required for the openbao key provider.");
        }
        this.addr = addr.replaceAll("/+$", "");
        this.token = token;
        this.mount = mount == null || mount.isBlank() ? "secret" : mount;
        this.secretPath = secretPath == null || secretPath.isBlank() ? "token-broker" : secretPath;
        this.http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5)).build();
    }

    @Override
    public byte[] privateKey() {
        HttpRequest req = HttpRequest.newBuilder(URI.create(addr + "/v1/" + mount + "/data/" + secretPath))
                .timeout(Duration.ofSeconds(10)).header("X-Vault-Token", token).GET().build();
        HttpResponse<byte[]> res;
        try {
            res = http.send(req, HttpResponse.BodyHandlers.ofByteArray());
        } catch (IOException e) {
            throw new IllegalStateException("OpenBao is unreachable when reading the OPRF key: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while reading the OPRF key from OpenBao.", e);
        }
        if (res.statusCode() != 200) throw new IllegalStateException("OpenBao returned " + res.statusCode() + " when reading the OPRF key.");
        String keyHex;
        try {
            keyHex = new ObjectMapper().readTree(res.body()).path("data").path("data").path("oprf_private_key_hex").asText(null);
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
}
