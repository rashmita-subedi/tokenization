package com.tokenization.tokenbroker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.client.BrokerClient;
import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.oprf.MatchTokens;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BrokerTest {

    private static final String RAM = "9812345678", SITA = "9841111178";
    private static final String MOBILE_TOKEN = "^9[6-8][0-9]{8}$";
    private static final ObjectMapper JSON = new ObjectMapper();

    private static JsonNode json(HttpResponse<String> res) throws Exception {
        return JSON.readTree(res.body());
    }

    @Test
    void sameMobileAtTwoBanksGetsTheSameToken() {
        try (TestBroker b = TestBroker.start(TestBroker.newDir())) {
            BrokerClient.GlobalToken a1 = b.client("SCB").globalToken("MOBILE", RAM);
            BrokerClient.GlobalToken n1 = b.client("NIC").globalToken("MOBILE", RAM);
            BrokerClient.GlobalToken n2 = b.client("NIC").globalToken("MOBILE", SITA);
            assertThat(a1.created()).isTrue();
            assertThat(n1.created()).isFalse();
            assertThat(n1.token()).as("same number, same token across banks").isEqualTo(a1.token());
            assertThat(n2.token()).as("different number, different token").isNotEqualTo(a1.token());
            assertThat(a1.token()).as("token keeps central's mobile format").matches(MOBILE_TOKEN);
            assertThat(a1.token()).isNotEqualTo(RAM);
        }
    }

    @Test
    void tokenIsStableAcrossARestart() {
        Path dir = TestBroker.newDir();
        BrokerClient.GlobalToken before;
        var keys = new java.util.LinkedHashMap<String, String>();
        try (TestBroker b = TestBroker.start(dir)) {
            before = b.client("SCB").globalToken("MOBILE", RAM);
            keys.putAll(b.keys);
        }
        try (TestBroker b = TestBroker.start(dir, TestBroker.Options.defaults().keys(keys))) {
            BrokerClient.GlobalToken after = b.client("NIC").globalToken("MOBILE", RAM);
            assertThat(after.token()).isEqualTo(before.token());
            assertThat(after.created()).isFalse();
        }
    }

    @Test
    void matchTokenDoesNotDependOnTheRandomBlinding() throws Exception {
        try (TestBroker b = TestBroker.start(TestBroker.newDir())) {
            List<String> wires = new ArrayList<>(), outs = new ArrayList<>();
            for (int i = 0; i < 2; i++) {
                P256Oprf.Blinded blinded = P256Oprf.blind(MatchTokens.oprfInput("MOBILE", RAM));
                String wire = Base64.getEncoder().encodeToString(blinded.request());
                wires.add(wire);
                JsonNode res = json(b.postAs("SCB", "/oprf/evaluate", "{\"type\":\"MOBILE\",\"blinded\":\"" + wire + "\"}"));
                outs.add(MatchTokens.fromOutput(P256Oprf.finalize(blinded, Base64.getDecoder().decode(res.path("evaluation").asText()))));
            }
            assertThat(wires.get(0)).as("what the broker sees differs every time").isNotEqualTo(wires.get(1));
            assertThat(outs.get(0)).as("but the result for the same value is identical").isEqualTo(outs.get(1));
        }
    }

    @Test
    void concurrentIssuesForTheSameValueReturnOneToken() throws Exception {
        try (TestBroker b = TestBroker.start(TestBroker.newDir(), TestBroker.Options.defaults().rate(1000))) {
            ExecutorService pool = Executors.newFixedThreadPool(20);
            List<Future<BrokerClient.GlobalToken>> futures = new ArrayList<>();
            for (int i = 0; i < 20; i++) {
                String bank = i % 2 == 1 ? "SCB" : "NIC";
                futures.add(pool.submit(() -> b.client(bank).globalToken("MOBILE", RAM)));
            }
            List<BrokerClient.GlobalToken> results = new ArrayList<>();
            for (var f : futures) results.add(f.get());
            pool.shutdown();
            assertThat(new HashSet<>(results.stream().map(BrokerClient.GlobalToken::token).toList())).hasSize(1);
            assertThat(results.stream().filter(BrokerClient.GlobalToken::created).count()).as("exactly one request created it").isEqualTo(1);
            assertThat(b.registry().size()).isEqualTo(1);
        }
    }

    @Test
    void missingWrongAndUnknownKeysAreRejectedWith401() throws Exception {
        try (TestBroker b = TestBroker.start(TestBroker.newDir())) {
            String body = "{\"type\":\"MOBILE\",\"matchToken\":\"mt_" + "a".repeat(32) + "\"}";
            for (String auth : Arrays.asList(null, "Bearer nope", "Basic abc")) {
                HttpResponse<String> res = b.post("/token/issue", auth, body);
                assertThat(res.statusCode()).isEqualTo(401);
                assertThat(json(res).path("status").asText()).isEqualTo("UNAUTHORIZED");
            }
        }
    }

    @Test
    void validationErrorsUseTheAgentEnvelopeNameTheFieldAndNeverEchoValues() throws Exception {
        try (TestBroker b = TestBroker.start(TestBroker.newDir())) {
            HttpResponse<String> res = b.postAs("SCB", "/oprf/evaluate", "{\"type\":\"MOBILE\",\"blinded\":\"AAAA\"}");
            JsonNode body = json(res);
            assertThat(res.statusCode()).isEqualTo(400);
            assertThat(body.path("statusCode").asInt()).isEqualTo(400);
            assertThat(body.path("code").asInt()).isEqualTo(41);
            assertThat(body.path("phrase").asText()).isEqualTo("Validation error");
            assertThat(body.at("/error/apiErrors/0/field").asText()).isEqualTo("blinded");
            assertThat(body.at("/error/apiErrors/0").has("rejectedValue")).isFalse();

            byte[] sevens = new byte[35];
            Arrays.fill(sevens, (byte) 7);
            res = b.postAs("SCB", "/oprf/evaluate", "{\"type\":\"MOBILE\",\"blinded\":\"" + Base64.getEncoder().encodeToString(sevens) + "\"}");
            assertThat(res.statusCode()).isEqualTo(400);
            assertThat(json(res).at("/error/apiErrors/0/message").asText()).isEqualTo("blinded is not a valid curve point");

            res = b.postAs("SCB", "/token/issue", "{\"type\":\"MOBILE\",\"matchToken\":\"not-a-token\"}");
            assertThat(res.statusCode()).isEqualTo(400);
            assertThat(json(res).at("/error/apiErrors/0/field").asText()).isEqualTo("matchToken");
            assertThat(res.body()).doesNotContain("not-a-token");

            res = b.postAs("SCB", "/token/issue", "{\"type\":\"PASSPORT\",\"matchToken\":\"mt_" + "a".repeat(32) + "\"}");
            assertThat(res.statusCode()).isEqualTo(400);
            assertThat(json(res).at("/error/apiErrors/0/field").asText()).isEqualTo("type");

            res = b.postAs("SCB", "/token/issue", "{bad");
            assertThat(res.statusCode()).isEqualTo(400);
            assertThat(json(res).path("message").asText()).isEqualTo("Malformed JSON request");

            res = b.postAs("SCB", "/token/issue", "{\"x\":\"" + "a".repeat(5000) + "\"}");
            assertThat(res.statusCode()).isEqualTo(413);

            res = b.postAs("SCB", "/nope", "{}");
            assertThat(res.statusCode()).isEqualTo(404);
            assertThat(json(res).path("message").asText()).isEqualTo("Not found.");
            assertThat(res.headers().firstValue("Cache-Control")).hasValue("no-store");
        }
    }

    @Test
    void clientRejectsBadMobilesBeforeAnyNetworkCallWithoutEchoingTheValue() {
        try (TestBroker b = TestBroker.start(TestBroker.newDir())) {
            for (String bad : List.of("98123456789", "9512345678", "+9779812345678", "98 12345678", "", "abcdefghij", "9812345678\n")) {
                assertThatThrownBy(() -> b.client("SCB").globalToken("MOBILE", bad))
                        .isInstanceOfSatisfying(ApiException.class, e -> {
                            assertThat(e.status()).isEqualTo(400);
                            assertThat(e.apiErrors().get(0).field()).isEqualTo("value");
                            assertThat(e.apiErrors().get(0).message()).isEqualTo("Please enter a valid mobile number.");
                            if (!bad.isEmpty()) assertThat(e.toBody().toString()).doesNotContain(bad);
                        });
            }
            assertThat(b.registry().size()).isZero();
        }
    }

    @Test
    void rateLimitGives429WithRetryAfterAndOtherBanksAreUnaffected() {
        try (TestBroker b = TestBroker.start(TestBroker.newDir(), TestBroker.Options.defaults().rate(3))) {
            String body = "{\"type\":\"MOBILE\",\"blinded\":\"AAAA\"}";
            List<Integer> statuses = new ArrayList<>();
            for (int i = 0; i < 5; i++) statuses.add(b.postAs("SCB", "/oprf/evaluate", body).statusCode());
            assertThat(statuses).as("first 3 are processed (and rejected as malformed), then limited").containsExactly(400, 400, 400, 429, 429);
            HttpResponse<String> limited = b.postAs("SCB", "/oprf/evaluate", body);
            assertThat(Integer.parseInt(limited.headers().firstValue("Retry-After").orElseThrow())).isGreaterThanOrEqualTo(1);
            assertThat(b.postAs("NIC", "/oprf/evaluate", body).statusCode()).as("NIC still processed").isEqualTo(400);
        }
    }

    @Test
    void dailyIssueCapStopsABankFromExhaustingTheTokenSpace() {
        try (TestBroker b = TestBroker.start(TestBroker.newDir(), TestBroker.Options.defaults().cap(2).rate(1000))) {
            BrokerClient c = b.client("SCB");
            c.globalToken("MOBILE", "9800000001");
            c.globalToken("MOBILE", "9800000002");
            assertThatThrownBy(() -> c.globalToken("MOBILE", "9800000003"))
                    .isInstanceOfSatisfying(ApiException.class, e -> assertThat(e.status()).isEqualTo(429));
            assertThat(c.globalToken("MOBILE", "9800000001").created()).as("existing values are still served").isFalse();
        }
    }

    @Test
    void brokerUnreachableGives503SoTheAgentCanQueueAndRetry() {
        TestBroker b = TestBroker.start(TestBroker.newDir());
        BrokerClient c = b.client("SCB");
        b.close();
        assertThatThrownBy(() -> c.globalToken("MOBILE", RAM))
                .isInstanceOfSatisfying(ApiException.class, e -> {
                    assertThat(e.status()).isEqualTo(503);
                    assertThat(e.getMessage()).doesNotContain(RAM);
                });
    }

    @Test
    void aWrongBankKeyIsA502IntegrationFaultNotACustomerInputError() {
        try (TestBroker b = TestBroker.start(TestBroker.newDir())) {
            BrokerClient c = new BrokerClient(b.url, "tbk_wrong", b.types);
            assertThatThrownBy(() -> c.globalToken("MOBILE", RAM))
                    .isInstanceOfSatisfying(ApiException.class, e -> assertThat(e.status()).isEqualTo(502));
        }
    }

    @Test
    void registryHoldsNoRealValue() throws Exception {
        Path dir = TestBroker.newDir();
        try (TestBroker b = TestBroker.start(dir)) {
            b.client("SCB").globalToken("MOBILE", RAM);
            b.client("NIC").globalToken("MOBILE", SITA);
            b.registry().jdbc().execute("PRAGMA wal_checkpoint(TRUNCATE)");
            try (Stream<Path> files = Files.list(dir)) {
                for (Path f : files.toList()) {
                    String bytes = new String(Files.readAllBytes(f), StandardCharsets.ISO_8859_1);
                    assertThat(bytes).as(f.getFileName() + " must not contain a real mobile number").doesNotContain(RAM).doesNotContain(SITA);
                }
            }
        }
    }

    @Test
    void healthAnswersWithoutAuthentication() throws Exception {
        try (TestBroker b = TestBroker.start(TestBroker.newDir())) {
            var res = TestBroker.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create(b.url + "/health")).build());
            assertThat(res.statusCode()).isEqualTo(200);
            assertThat(json(res).path("status").asText()).isEqualTo("UP");
        }
    }

    @Test
    void everyCallIsAuditedWithBankActionAndStatusButNoData() {
        try (TestBroker b = TestBroker.start(TestBroker.newDir())) {
            b.client("SCB").globalToken("MOBILE", RAM);
            b.post("/token/issue", "Bearer nope", "{}");
            var rows = b.registry().jdbc().queryForList("SELECT bank, action, status FROM audit ORDER BY id");
            assertThat(rows).extracting(r -> r.get("bank") + " " + r.get("action") + " " + r.get("status")).containsExactly(
                    "SCB POST /oprf/evaluate 200", "SCB POST /token/issue 200", "null POST /token/issue 401");
        }
    }
}
