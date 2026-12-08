package com.tokenization.tokenbroker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.client.BrokerClient;
import com.tokenization.tokenbroker.client.ShareDirectory;
import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.keys.WrappedFileKeyProvider;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.tokenization.tokenbroker.oprf.ThresholdOprf;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Threshold mode with real broker processes: three banks' share services (2 of 3), a registry that holds no key, and,
 * for comparison, a single broker holding the whole key.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class ThresholdBrokerTest {

    private static final String RAM = "9812345678", SITA = "9841111178", HARI = "9851234500";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final List<String> MEMBERS = List.of("SCB", "NIC", "B3");

    private static byte[] key;
    private static TestBroker single;
    private static final List<TestBroker> shareServices = new ArrayList<>();
    private static TestBroker registry;
    private static ShareDirectory directory;
    private static Path directoryFile;

    @BeforeAll
    static void startEverything() throws Exception {
        key = P256Oprf.generatePrivateKey();
        single = startWithKey(TestBroker.newDir(), key);

        List<ThresholdOprf.Share> shares = ThresholdOprf.split(key, 2, 3);
        List<ShareDirectory.Member> members = new ArrayList<>();
        for (ThresholdOprf.Share s : shares) {
            TestBroker svc = startWithKey(TestBroker.newDir(), s.secret(), "--broker.mode=share", "--broker.share-index=" + s.index());
            shareServices.add(svc);
            members.add(new ShareDirectory.Member(s.index(), MEMBERS.get(s.index() - 1), svc.url, s.publicShare()));
        }
        directory = new ShareDirectory(1, 2, P256Oprf.publicKey(key), members);
        directoryFile = Files.createTempDirectory("shares-").resolve("shares.json");
        directory.write(directoryFile);
        Path regDir = TestBroker.newDir();
        Files.delete(Files.createFile(regDir.resolve("no-key")));      // the registry gets no key file at all
        registry = TestBroker.start(regDir, TestBroker.Options.defaults().args(
                "--broker.mode=registry", "--broker.shares-file=" + directoryFile, "--broker.key-file=" + regDir.resolve("absent.json")));
    }

    @AfterAll
    static void stopEverything() {
        if (registry != null) registry.close();
        shareServices.forEach(TestBroker::close);
        if (single != null) single.close();
    }

    /** SCB's (or NIC's) agent in threshold mode, with its key at each share service, using {@code registryOf} for tokens. */
    private static BrokerClient thresholdClient(String bank, TestBroker registryOf) {
        Map<String, String> keys = new LinkedHashMap<>();
        for (int i = 0; i < MEMBERS.size(); i++) keys.put(MEMBERS.get(i), shareServices.get(i).keys.get(bank));
        return BrokerClient.threshold(registryOf.url, registryOf.keys.get(bank), registryOf.types, directory, keys, TestBroker.HTTP);
    }

    @Test
    @Order(1)
    void thresholdGivesTheSameMatchTokenAsTheWholeKey() {
        // Same registry (the single broker's, bound to k's fingerprint, which the group key equals): the threshold client
        // only gets the same token if it computed exactly the same match token without ever holding k.
        String viaWholeKey = single.client("SCB").globalToken("MOBILE", RAM).token();
        BrokerClient.GlobalToken viaShares = thresholdClient("NIC", single).globalToken("MOBILE", RAM);
        assertThat(viaShares.token()).isEqualTo(viaWholeKey);
        assertThat(viaShares.created()).isFalse();
    }

    @Test
    @Order(2)
    void twoBanksGetOneTokenThroughTheShareServicesAndTheKeylessRegistry() throws Exception {
        BrokerClient.GlobalToken scb = thresholdClient("SCB", registry).globalToken("MOBILE", SITA);
        BrokerClient.GlobalToken nic = thresholdClient("NIC", registry).globalToken("MOBILE", SITA);
        assertThat(scb.created()).isTrue();
        assertThat(nic.created()).isFalse();
        assertThat(nic.token()).isEqualTo(scb.token());
        assertThat(thresholdClient("SCB", registry).globalToken("MOBILE", HARI).token()).isNotEqualTo(scb.token());

        JsonNode health = JSON.readTree(TestBroker.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create(registry.url + "/health")).build()).body());
        assertThat(health.path("mode").asText()).isEqualTo("registry");
        assertThat(registry.registry().meta("oprf_key_fingerprint")).isEqualTo(P256Oprf.fingerprint(key));
    }

    @Test
    @Order(3)
    void eachServiceAnswersOnlyItsOwnEndpoint() throws Exception {
        String blinded = Base64.getEncoder().encodeToString(P256Oprf.blind("x".getBytes()).request());
        var noEval = registry.postAs("SCB", "/oprf/evaluate", "{\"type\":\"MOBILE\",\"blinded\":\"" + blinded + "\"}");
        assertThat(noEval.statusCode()).isEqualTo(404);
        var noIssue = shareServices.get(0).postAs("SCB", "/token/issue", "{\"type\":\"MOBILE\",\"matchToken\":\"mt_" + "ab".repeat(16) + "\"}");
        assertThat(noIssue.statusCode()).isEqualTo(404);

        var eval = shareServices.get(1).postAs("NIC", "/oprf/evaluate", "{\"type\":\"MOBILE\",\"blinded\":\"" + blinded + "\"}");
        JsonNode body = JSON.readTree(eval.body());
        assertThat(eval.statusCode()).isEqualTo(200);
        assertThat(body.path("index").asInt()).isEqualTo(2);
        assertThat(ThresholdOprf.verify(directory.members().get(1).publicShare(), Base64.getDecoder().decode(blinded),
                Base64.getDecoder().decode(body.path("evaluation").asText()), Base64.getDecoder().decode(body.path("proof").asText()))).isTrue();
    }

    @Test
    @Order(4)
    void aShareServiceRefusesToStartWithAShareThatIsNotItsOwn() {
        assertThatThrownBy(() -> startWithKey(TestBroker.newDir(), P256Oprf.generatePrivateKey(), "--broker.mode=share",
                "--broker.share-index=3", "--broker.shares-file=" + directoryFile))
                .hasStackTraceContaining("is not share 3");
    }

    @Test
    @Order(5)
    void aWrongAnswerIsRejectedByItsProofAndTheOtherSharesAreUsed() {
        // B3's share service is replaced by one with a different key: its proof fails, SCB and NIC still make 2 of 3
        try (TestBroker rogue = startWithKey(TestBroker.newDir(), P256Oprf.generatePrivateKey(), "--broker.mode=share", "--broker.share-index=3")) {
            List<ShareDirectory.Member> m = new ArrayList<>(directory.members());
            m.set(2, new ShareDirectory.Member(3, "B3", rogue.url, m.get(2).publicShare()));
            ShareDirectory withRogue = new ShareDirectory(1, 2, directory.groupPublicKey(), m);
            Map<String, String> keys = Map.of("SCB", shareServices.get(0).keys.get("SCB"), "NIC", shareServices.get(1).keys.get("SCB"),
                    "B3", rogue.keys.get("SCB"));
            List<String> warnings = new ArrayList<>();
            BrokerClient c = BrokerClient.threshold(registry.url, registry.keys.get("SCB"), registry.types, withRogue, keys, TestBroker.HTTP);
            c.onWarning(warnings::add);

            String expected = thresholdClient("NIC", registry).globalToken("MOBILE", SITA).token();
            // ask until the rogue answered among the first two (answers race), to see its proof rejected
            for (int i = 0; i < 20 && warnings.isEmpty(); i++) assertThat(c.globalToken("MOBILE", SITA).token()).isEqualTo(expected);
            assertThat(warnings).anyMatch(w -> w.contains("B3") && w.contains("invalid proof"));

            // with NIC's key unusable, only SCB and the rogue answer: one valid share is not enough
            BrokerClient withoutNic = BrokerClient.threshold(registry.url, registry.keys.get("SCB"), registry.types, withRogue,
                    Map.of("SCB", keys.get("SCB"), "NIC", "tbk_wrong", "B3", keys.get("B3")), TestBroker.HTTP);
            assertThatThrownBy(() -> withoutNic.globalToken("MOBILE", SITA))
                    .isInstanceOf(ApiException.class)
                    .hasMessageContaining("1 of the 2 needed")
                    .hasMessageContaining("NIC: answered 401")
                    .hasMessageContaining("B3: invalid proof");
        }
    }

    @Test
    @Order(6)
    void oneShareServiceDownStillWorksTwoDownGives503() {
        BrokerClient scb = thresholdClient("SCB", registry);
        String known = scb.globalToken("MOBILE", SITA).token();

        shareServices.get(2).close();                                       // B3 down: 2 of 3 left
        assertThat(scb.globalToken("MOBILE", SITA).token()).isEqualTo(known);

        shareServices.get(1).close();                                       // NIC down too: 1 of 3 left
        assertThatThrownBy(() -> scb.globalToken("MOBILE", "9861234567"))
                .isInstanceOf(ApiException.class)
                .satisfies(e -> assertThat(((ApiException) e).status()).isEqualTo(503))
                .hasMessageContaining("1 of the 2 needed");
    }

    @Test
    void notEnoughKeysForTheThresholdIsRefusedUpFront() {
        assertThatThrownBy(() -> BrokerClient.threshold(registry.url, "k", registry.types, directory, Map.of("SCB", "k"), TestBroker.HTTP))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("only 1 of the share services");
    }

    private static TestBroker startWithKey(Path dir, byte[] k, String... args) {
        new WrappedFileKeyProvider(dir.resolve("oprf-key.wrapped.json"), TestBroker.MASTER).store(k);
        return TestBroker.start(dir, TestBroker.Options.defaults().args(args));
    }
}
