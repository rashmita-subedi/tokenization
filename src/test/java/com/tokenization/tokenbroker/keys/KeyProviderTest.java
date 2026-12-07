package com.tokenization.tokenbroker.keys;

import com.tokenization.tokenbroker.TestBroker;
import com.tokenization.tokenbroker.config.BrokerProperties;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class KeyProviderTest {

    @Test
    void fileProviderNeverSilentlyCreatesAReplacementKeyUnlessAsked() {
        var p = new WrappedFileKeyProvider(TestBroker.newDir().resolve("k.json"), TestBroker.MASTER);
        assertThatThrownBy(p::privateKey).hasMessageContaining("init-key\" first");
        byte[] created = p.privateKey(true);
        assertThat(p.privateKey()).as("reloads the same key").isEqualTo(created);
    }

    @Test
    void wrongMasterKeyCannotUnwrapTheOprfKey() {
        Path file = TestBroker.newDir().resolve("k.json");
        new WrappedFileKeyProvider(file, TestBroker.MASTER).privateKey(true);
        var other = new WrappedFileKeyProvider(file, HexFormat.of().formatHex(P256Oprf.generatePrivateKey()));
        assertThatThrownBy(other::privateKey).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void masterKeyMustBe256BitsOfHex() {
        assertThatThrownBy(() -> new WrappedFileKeyProvider(Path.of("x"), "abc")).hasMessageContaining("MASTER_KEY must be 64 hex");
        assertThatThrownBy(() -> new WrappedFileKeyProvider(Path.of("x"), null)).hasMessageContaining("MASTER_KEY must be 64 hex");
    }

    @Test
    void openBaoProviderReadsTheKeyFromKvV2WithTheTokenHeader() throws Exception {
        byte[] key = P256Oprf.generatePrivateKey();
        AtomicReference<String> seenUrl = new AtomicReference<>(), seenToken = new AtomicReference<>();
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/", ex -> {
            seenUrl.set(ex.getRequestURI().toString());
            seenToken.set(ex.getRequestHeaders().getFirst("X-Vault-Token"));
            byte[] body = ("{\"data\":{\"data\":{\"oprf_private_key_hex\":\"" + HexFormat.of().formatHex(key) + "\"}}}").getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        srv.start();
        try {
            var p = new OpenBaoKeyProvider("http://127.0.0.1:" + srv.getAddress().getPort(), "s.test", "secret", "token-broker");
            assertThat(p.privateKey()).isEqualTo(key);
            assertThat(seenUrl.get()).isEqualTo("/v1/secret/data/token-broker");
            assertThat(seenToken.get()).isEqualTo("s.test");
        } finally {
            srv.stop(0);
        }
    }

    @Test
    void openBaoProviderFailsLoudlyOnMissingFieldBadKeyOrErrorStatus() throws Exception {
        record Answer(int status, String body) { }
        List<Answer> answers = List.of(
                new Answer(200, "{\"data\":{\"data\":{}}}"),
                new Answer(200, "{\"data\":{\"data\":{\"oprf_private_key_hex\":\"00\"}}}"),
                new Answer(403, "{}"));
        AtomicInteger i = new AtomicInteger();
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/", ex -> {
            Answer a = answers.get(i.getAndIncrement());
            byte[] body = a.body().getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(a.status(), body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        srv.start();
        try {
            var p = new OpenBaoKeyProvider("http://127.0.0.1:" + srv.getAddress().getPort(), "t", null, null);
            assertThatThrownBy(p::privateKey).hasMessageContaining("no valid oprf_private_key_hex");
            assertThatThrownBy(p::privateKey).hasMessageContaining("not a valid P-256 private key");
            assertThatThrownBy(p::privateKey).hasMessageContaining("returned 403");
        } finally {
            srv.stop(0);
        }
    }

    @Test
    void factoryChoosesByKeyProviderAndRejectsUnknownValues() {
        var bao = BrokerProperties.OpenBao.withToken("http://x", "t", "secret", "token-broker");
        assertThat(KeyProviders.create(BrokerProperties.of("b", "d", "file", "k.json", TestBroker.MASTER, bao)))
                .isInstanceOf(WrappedFileKeyProvider.class);
        assertThat(KeyProviders.create(BrokerProperties.of("b", "d", "openbao", "k.json", null, bao)))
                .isInstanceOf(OpenBaoKeyProvider.class);
        assertThatThrownBy(() -> KeyProviders.create(BrokerProperties.of("b", "d", "kms", "k.json", null, bao)))
                .hasMessageContaining("Unknown KEY_PROVIDER");
    }
}
