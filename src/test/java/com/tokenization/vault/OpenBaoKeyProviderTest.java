package com.tokenization.vault;

import com.tokenization.vault.config.VaultProperties.OpenBao;
import com.tokenization.vault.crypto.OpenBaoKeyProvider;
import com.tokenization.vault.domain.PiType;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Runs the provider against a tiny fake of OpenBao's KV v2 API, including check-and-set. Not a substitute for a real server. */
class OpenBaoKeyProviderTest {

    private HttpServer server;
    private final AtomicInteger version = new AtomicInteger(1);
    private volatile String data;
    private volatile String tokenSeen;
    private volatile boolean forceCasConflictOnce;

    private static String k() {
        return Base64.getEncoder().encodeToString(new byte[32]);
    }

    private static String secretJson(int current) {
        StringBuilder sb = new StringBuilder("{");
        for (PiType t : PiType.values()) {
            sb.append("\"").append(t).append(".current\":\"").append(current).append("\",");
            for (int v = 1; v <= current; v++) sb.append("\"").append(t).append(".v").append(v).append("\":\"").append(k()).append("\",");
            sb.append("\"").append(t).append(".hmac\":\"").append(k()).append("\",");
        }
        sb.setLength(sb.length() - 1);
        return sb.append("}").toString();
    }

    @BeforeEach
    void start() throws Exception {
        data = secretJson(1);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/secret/data/bank-vault", ex -> {
            tokenSeen = ex.getRequestHeaders().getFirst("X-Vault-Token");
            byte[] out;
            int status = 200;
            if ("GET".equals(ex.getRequestMethod())) {
                out = ("{\"data\":{\"data\":" + data + ",\"metadata\":{\"version\":" + version.get() + "}}}").getBytes(StandardCharsets.UTF_8);
            } else {
                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                int cas = Integer.parseInt(body.replaceAll("(?s).*\"cas\":(\\d+).*", "$1"));
                if (forceCasConflictOnce) {
                    forceCasConflictOnce = false;
                    version.incrementAndGet();                      // somebody else wrote first
                }
                if (cas != version.get()) {
                    status = 400;
                    out = "{\"errors\":[\"check-and-set parameter did not match the current version\"]}".getBytes(StandardCharsets.UTF_8);
                } else {
                    data = body.replaceAll("(?s).*\"data\":(\\{.*\\})\\}\\s*$", "$1");
                    version.incrementAndGet();
                    out = "{}".getBytes(StandardCharsets.UTF_8);
                }
            }
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(status, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private OpenBaoKeyProvider provider() {
        return new OpenBaoKeyProvider(new OpenBao("http://127.0.0.1:" + server.getAddress().getPort(), "tok-123", "secret", "bank-vault",
                Duration.ofMinutes(5), Duration.ofSeconds(2)));
    }

    @Test
    void readsKeysAndSendsToken() {
        OpenBaoKeyProvider p = provider();
        p.verify();
        assertThat(p.currentVersion(PiType.MOBILE)).isEqualTo(1);
        assertThat(p.encryptionKey(PiType.MOBILE, 1).getEncoded()).hasSize(32);
        assertThat(tokenSeen).isEqualTo("tok-123");
    }

    @Test
    void rotateAddsVersionAndKeepsOldOnes() {
        OpenBaoKeyProvider p = provider();
        assertThat(p.rotate(PiType.MOBILE)).isEqualTo(2);
        assertThat(p.currentVersion(PiType.MOBILE)).isEqualTo(2);
        assertThat(p.encryptionKey(PiType.MOBILE, 1)).isNotNull();   // old rows can still be read
        assertThat(p.currentVersion(PiType.NAME)).isEqualTo(1);       // other types untouched
    }

    @Test
    void rotateRetriesAfterConcurrentWriter() {
        forceCasConflictOnce = true;
        assertThat(provider().rotate(PiType.EMAIL)).isEqualTo(2);
    }

    @Test
    void missingKeyFailsVerifyWithoutLeakingMaterial() {
        data = data.replace("\"TEXT.hmac\"", "\"TEXT.other\"");
        assertThatThrownBy(() -> provider().verify()).isInstanceOf(IllegalStateException.class).hasMessageContaining("TEXT.hmac");
    }

    @Test
    void malformedKeyIsRejected() {
        data = data.replaceFirst("\"MOBILE.hmac\":\"[^\"]*\"", "\"MOBILE.hmac\":\"AAAA\"");
        assertThatThrownBy(() -> provider().verify()).hasMessageContaining("32 bytes");
    }
}
