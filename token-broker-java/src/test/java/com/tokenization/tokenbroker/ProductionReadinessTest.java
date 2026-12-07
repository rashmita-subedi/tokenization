package com.tokenization.tokenbroker;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.broker.BankDirectory;
import com.tokenization.tokenbroker.broker.ProductionGuard;
import com.tokenization.tokenbroker.client.BrokerClient;
import com.tokenization.tokenbroker.client.Tls;
import com.tokenization.tokenbroker.config.BrokerProperties;
import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.tokenization.tokenbroker.tools.AddBankCommand;
import com.tokenization.tokenbroker.tools.BackupCommands;
import com.tokenization.tokenbroker.keys.WrappedFileKeyProvider;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.Test;
import org.springframework.boot.web.server.Ssl;

import javax.net.ssl.SSLContext;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The go-live safeguards: key binding, TLS/mTLS with pinned bank certificates, production mode, backups. */
class ProductionReadinessTest {

    private static final String RAM = "9812345678";
    private static final char[] PW = TestCerts.PASSWORD.toCharArray();

    // ------------------------------------------------------------------ key binding

    @Test
    void brokerRefusesToStartWithADifferentKeyThanTheRegistryWasBuiltWith() throws Exception {
        Path dir = TestBroker.newDir();
        Map<String, String> keys;
        String token;
        try (TestBroker b = TestBroker.start(dir)) {
            token = b.client("SCB").globalToken("MOBILE", RAM).token();
            keys = b.keys;
        }
        Path keyFile = dir.resolve("oprf-key.wrapped.json");
        byte[] original = Files.readAllBytes(keyFile);
        Files.delete(keyFile);   // someone "fixes" a lost key by creating a new one: TestBroker.start makes a fresh key

        assertThatThrownBy(() -> TestBroker.start(dir, TestBroker.Options.defaults().keys(keys)))
                .hasStackTraceContaining("does not match the key this registry was built with");

        Files.write(keyFile, original);   // the original key comes back: everything works again, same token
        try (TestBroker b = TestBroker.start(dir, TestBroker.Options.defaults().keys(keys))) {
            assertThat(b.client("NIC").globalToken("MOBILE", RAM).token()).isEqualTo(token);
        }
    }

    // ------------------------------------------------------------------ plain HTTP

    @Test
    void plainHttpOnANetworkInterfaceIsRefusedUnlessExplicitlyAllowed() {
        assertThatThrownBy(() -> TestBroker.start(TestBroker.newDir(), TestBroker.Options.defaults().args("--server.address=0.0.0.0")))
                .hasStackTraceContaining("plain HTTP on");
        var dev = BrokerProperties.of("b", "d", "file", "k", TestBroker.MASTER, null);
        var allowed = new BrokerProperties("b", "d", "file", "k", TestBroker.MASTER, null, false, true);
        var banks = new BankDirectory(List.of());
        ProductionGuard.check(dev, InetAddress.getLoopbackAddress(), null, banks);         // loopback: fine
        ProductionGuard.check(allowed, address("10.0.0.5"), null, banks);                  // explicitly allowed (TLS proxy)
        assertThatThrownBy(() -> ProductionGuard.check(dev, address("10.0.0.5"), null, banks)).hasMessageContaining("plain HTTP on 10.0.0.5");
    }

    @Test
    void clientRefusesPlainHttpToARemoteBroker() {
        var types = com.tokenization.tokenbroker.types.IdentifierTypes.load(null);
        assertThatThrownBy(() -> new BrokerClient("http://broker.internal:8095", "k", types)).hasMessageContaining("must be https://");
        new BrokerClient("http://localhost:8095", "k", types);    // development
        new BrokerClient("https://broker.internal:8095", "k", types);
    }

    // ------------------------------------------------------------------ production mode

    @Test
    void productionModeListsEveryMissingSafeguard() {
        var p = new BrokerProperties("b", "d", "file", "k", TestBroker.MASTER, null, true, true);
        var banks = new BankDirectory(List.of(new BankDirectory.Bank("SCB", new byte[32], 60, 1000)));
        assertThatThrownBy(() -> ProductionGuard.check(p, address("10.0.0.5"), null, banks))
                .hasMessageContaining("production mode")
                .hasMessageContaining("TLS is off")
                .hasMessageContaining("client certificates are not required")
                .hasMessageContaining("ALLOW_PLAIN_HTTP must not be set")
                .hasMessageContaining("KEY_PROVIDER=file is for development")
                .hasMessageContaining("without a pinned client certificate (certSha256): SCB");

        var bao = BrokerProperties.OpenBao.withToken("http://bao:8200", "t", "secret", "token-broker");
        var plainBao = new BrokerProperties("b", "d", "openbao", "k", null, bao, true, false);
        assertThatThrownBy(() -> ProductionGuard.check(plainBao, address("10.0.0.5"), mtls(), pinned()))
                .hasMessageContaining("BAO_ADDR must be an https:// URL");

        var good = new BrokerProperties("b", "d", "openbao", "k", null,
                BrokerProperties.OpenBao.withToken("https://bao:8200", "t", "secret", "token-broker"), true, false);
        ProductionGuard.check(good, address("10.0.0.5"), mtls(), pinned());
    }

    /**
     * Full production start: TLS, mTLS with pinned bank certificates, key from an https OpenBao with a private CA and
     * AppRole login (secret id from a file). Then the pin is enforced per bank.
     */
    @Test
    void productionBrokerServesBanksOverMutualTlsWithPinnedCertificates() throws Exception {
        Path dir = TestBroker.newDir();
        Path server = TestCerts.keyStore(dir, "broker"), scb = TestCerts.keyStore(dir, "scb"), nic = TestCerts.keyStore(dir, "nic"),
                rogue = TestCerts.keyStore(dir, "rogue");
        Path bankTrust = TestCerts.trustStore(dir.resolve("banks-trust.p12"), scb, nic, rogue);   // rogue is trusted but pinned to no bank
        Path brokerCa = TestCerts.pem(dir.resolve("broker-ca.pem"), server);
        Map<String, String> keys = writePinnedBanks(dir, Map.of("SCB", scb, "NIC", nic));

        byte[] oprfKey = P256Oprf.generatePrivateKey();
        Path secretIdFile = Files.writeString(dir.resolve("secret-id"), "sid-123\n");
        HttpsServer bao = fakeOpenBao(server, oprfKey);
        try (TestBroker b = TestBroker.start(dir, TestBroker.Options.defaults().keys(keys).args(
                "--broker.production=true",
                "--server.ssl.enabled=true", "--server.ssl.client-auth=need",
                "--server.ssl.key-store=" + server, "--server.ssl.key-store-password=" + TestCerts.PASSWORD,
                "--server.ssl.trust-store=" + bankTrust, "--server.ssl.trust-store-password=" + TestCerts.PASSWORD,
                "--broker.key-provider=openbao",
                "--broker.openbao.addr=https://127.0.0.1:" + bao.getAddress().getPort(),
                "--broker.openbao.ca-cert=" + brokerCa,
                "--broker.openbao.role-id=role-abc",
                "--broker.openbao.secret-id-file=" + secretIdFile))) {

            assertThat(b.url).startsWith("https://");
            BrokerClient scbClient = new BrokerClient(b.url, keys.get("SCB"), b.types, Tls.mutual(scb, PW, brokerCa, null));
            BrokerClient nicClient = new BrokerClient(b.url, keys.get("NIC"), b.types, Tls.mutual(nic, PW, brokerCa, null));
            String token = scbClient.globalToken("MOBILE", RAM).token();
            assertThat(nicClient.globalToken("MOBILE", RAM).token()).as("same token across banks over mTLS").isEqualTo(token);

            // SCB's API key on NIC's (trusted) certificate: rejected by the pin, reported to the agent as an integration fault
            BrokerClient stolenKey = new BrokerClient(b.url, keys.get("SCB"), b.types, Tls.mutual(nic, PW, brokerCa, null));
            assertThatThrownBy(() -> stolenKey.globalToken("MOBILE", RAM)).isInstanceOf(ApiException.class)
                    .satisfies(e -> assertThat(((ApiException) e).status()).isEqualTo(502));
            BrokerClient rogueCert = new BrokerClient(b.url, keys.get("SCB"), b.types, Tls.mutual(rogue, PW, brokerCa, null));
            assertThatThrownBy(() -> rogueCert.globalToken("MOBILE", RAM)).satisfies(e -> assertThat(((ApiException) e).status()).isEqualTo(502));

            // no client certificate at all: the TLS handshake itself fails
            BrokerClient noCert = new BrokerClient(b.url, keys.get("SCB"), b.types, Tls.trusting(brokerCa, null));
            assertThatThrownBy(() -> noCert.globalToken("MOBILE", RAM)).isInstanceOf(ApiException.class)
                    .satisfies(e -> assertThat(((ApiException) e).status()).as("a TLS configuration fault, not 'retry later'").isEqualTo(502));
            // a certificate the broker does not trust at all
            Path stranger = TestCerts.keyStore(dir, "stranger");
            BrokerClient untrusted = new BrokerClient(b.url, keys.get("SCB"), b.types, Tls.mutual(stranger, PW, brokerCa, null));
            assertThatThrownBy(() -> untrusted.globalToken("MOBILE", RAM))
                    .satisfies(e -> assertThat(((ApiException) e).status()).isEqualTo(502));

            // plain HTTP to the TLS port is answered "400 requires TLS" and nothing else
            var plain = TestBroker.send(HttpRequest.newBuilder(URI.create(b.url.replace("https", "http") + "/health")).build());
            assertThat(plain.statusCode()).isEqualTo(400);
            assertThat(plain.body()).doesNotContain("registrySize");

            assertThat(b.registry().meta("oprf_key_fingerprint")).as("registry bound to the OpenBao key").isEqualTo(P256Oprf.fingerprint(oprfKey));
        } finally {
            bao.stop(0);
        }
    }

    @Test
    void productionModeRefusesTheDevelopmentSetup() {
        assertThatThrownBy(() -> TestBroker.start(TestBroker.newDir(), TestBroker.Options.defaults().args("--broker.production=true")))
                .hasStackTraceContaining("Refusing to start in production mode");
    }

    // ------------------------------------------------------------------ bank certificates

    @Test
    void addBankPinsTheClientCertificateAndBadPinsFailLoudly() throws Exception {
        Path dir = TestBroker.newDir();
        Path scb = TestCerts.keyStore(dir, "scb");
        Path pem = TestCerts.pem(dir.resolve("scb.pem"), scb);
        Path banks = dir.resolve("banks.json");
        assertThat(AddBankCommand.run(new String[]{"SCB", "30", "500", "--cert=" + pem}, Map.of("BANKS_FILE", banks.toString()))).isZero();
        var entry = new ObjectMapper().readTree(banks.toFile()).path("SCB");
        assertThat(entry.path("certSha256").asText()).isEqualTo(Tls.certSha256(TestCerts.certificate(scb)));
        assertThat(entry.path("ratePerMinute").asInt()).isEqualTo(30);
        assertThat(BankDirectory.load(banks).banks().get(0).certSha256()).isNotNull();

        assertThat(AddBankCommand.run(new String[]{"NIC", "--cert=" + dir.resolve("missing.pem")}, Map.of("BANKS_FILE", banks.toString()))).isEqualTo(1);
        assertThatThrownBy(() -> BankDirectory.certPin("SCB", "abc")).hasMessageContaining("certSha256 must be");
        assertThat(BankDirectory.certPin("SCB", "AB:".repeat(31) + "AB")).hasSize(32);
    }

    // ------------------------------------------------------------------ backups

    @Test
    void backupWhileRunningVerifiesAndRestoresToTheSameTokens() throws Exception {
        Path dir = TestBroker.newDir();
        Path target = TestBroker.newDir();
        Map<String, String> env = new LinkedHashMap<>(Map.of(
                "DB_FILE", dir.resolve("registry.db").toString(), "BANKS_FILE", dir.resolve("banks.json").toString(),
                "KEY_FILE", dir.resolve("oprf-key.wrapped.json").toString(), "MASTER_KEY", TestBroker.MASTER));
        String token;
        Map<String, String> keys;
        try (TestBroker b = TestBroker.start(dir)) {
            token = b.client("SCB").globalToken("MOBILE", RAM).token();
            b.client("NIC").globalToken("MOBILE", "9841111178");
            keys = b.keys;
            assertThat(BackupCommands.backup(new String[]{target.toString()}, env)).as("backup while the broker runs").isZero();
        }
        Path backup;
        try (Stream<Path> s = Files.list(target)) {
            backup = s.findFirst().orElseThrow();
        }
        assertThat(BackupCommands.verify(new String[]{backup.toString()}, env)).as("verified with the right key").isZero();

        // the wrong key is detected
        Path otherKey = TestBroker.newDir().resolve("k.json");
        new WrappedFileKeyProvider(otherKey, TestBroker.MASTER).privateKey(true);
        Map<String, String> wrongKey = new LinkedHashMap<>(env);
        wrongKey.put("KEY_FILE", otherKey.toString());
        assertThat(BackupCommands.verify(new String[]{backup.toString()}, wrongKey)).isEqualTo(1);

        // restore drill: backup + original key in a fresh folder gives the same tokens
        Path restored = TestBroker.newDir();
        Files.copy(backup.resolve("registry.db"), restored.resolve("registry.db"));
        Files.copy(backup.resolve("banks.json"), restored.resolve("banks.json"));
        Files.copy(dir.resolve("oprf-key.wrapped.json"), restored.resolve("oprf-key.wrapped.json"));
        try (TestBroker b = TestBroker.start(restored, TestBroker.Options.defaults().keys(keys))) {
            assertThat(b.registry().size()).isEqualTo(2);
            assertThat(b.client("NIC").globalToken("MOBILE", RAM)).isEqualTo(new BrokerClient.GlobalToken(token, false));
        }

        // a changed file is detected
        Files.writeString(backup.resolve("banks.json"), "{}");
        assertThat(BackupCommands.verify(new String[]{backup.toString()}, env)).isEqualTo(1);
    }

    // ------------------------------------------------------------------ helpers

    private static InetAddress address(String ip) {
        try {
            return InetAddress.getByName(ip);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static Ssl mtls() {
        Ssl ssl = new Ssl();
        ssl.setEnabled(true);
        ssl.setClientAuth(Ssl.ClientAuth.NEED);
        return ssl;
    }

    private static BankDirectory pinned() {
        return new BankDirectory(List.of(new BankDirectory.Bank("SCB", new byte[32], 60, 1000, new byte[32])));
    }

    private static Map<String, String> writePinnedBanks(Path dir, Map<String, Path> certs) throws Exception {
        Map<String, String> keys = new LinkedHashMap<>();
        Map<String, Object> banks = new LinkedHashMap<>();
        for (var e : certs.entrySet()) {
            byte[] raw = new byte[24];
            new SecureRandom().nextBytes(raw);
            String key = "tbk_" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
            keys.put(e.getKey(), key);
            banks.put(e.getKey(), Map.of("keySha256", HexFormat.of().formatHex(BankDirectory.sha256(key)), "ratePerMinute", 60,
                    "dailyIssueCap", 1000, "certSha256", Tls.certSha256(TestCerts.certificate(e.getValue()))));
        }
        new ObjectMapper().writeValue(dir.resolve("banks.json").toFile(), banks);
        return keys;
    }

    /** https OpenBao stand-in: AppRole login (role-abc / sid-123) then KV v2 read with the issued token. */
    private static HttpsServer fakeOpenBao(Path serverKeyStore, byte[] oprfKey) throws Exception {
        SSLContext ssl = Tls.mutual(serverKeyStore, PW, null, null);
        HttpsServer srv = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.setHttpsConfigurator(new HttpsConfigurator(ssl));
        srv.createContext("/v1/auth/approle/login", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            boolean ok = body.contains("\"role_id\":\"role-abc\"") && body.contains("\"secret_id\":\"sid-123\"");
            byte[] out = (ok ? "{\"auth\":{\"client_token\":\"s.approle\"}}" : "{}").getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(ok ? 200 : 400, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        srv.createContext("/v1/secret/data/token-broker", ex -> {
            boolean ok = "s.approle".equals(ex.getRequestHeaders().getFirst("X-Vault-Token"));
            byte[] out = (ok ? "{\"data\":{\"data\":{\"oprf_private_key_hex\":\"" + HexFormat.of().formatHex(oprfKey) + "\"}}}" : "{}")
                    .getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(ok ? 200 : 403, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        srv.start();
        return srv;
    }
}
