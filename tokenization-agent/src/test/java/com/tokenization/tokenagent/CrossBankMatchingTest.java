package com.tokenization.tokenagent;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenagent.support.Agent;
import com.tokenization.tokenagent.support.FakeBroker;
import com.tokenization.tokenagent.support.FakeCentral;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Blocker 1 of ARCHITECTURE.md: two banks, each with its own agent, vault and keys, send central the SAME global customer
 * ID for the same mobile number (field globalCustomerId), through the broker's blinded exchange, without the broker ever
 * seeing the number. customerNumber carries each bank's own token.
 */
class CrossBankMatchingTest {

    @TempDir static Path dir;
    static FakeBroker broker;
    static FakeCentral central;
    static Agent scb, nic;
    static final ObjectMapper MAPPER = new ObjectMapper();

    @BeforeAll
    static void start() throws Exception {
        broker = new FakeBroker();
        central = new FakeCentral();
        scb = Agent.embedded(dir.resolve("scb"), central.url(), Agent.broker(broker));
        nic = Agent.embedded(dir.resolve("nic"), central.url(), Agent.broker(broker));
    }

    @AfterAll
    static void stop() {
        scb.close();
        nic.close();
        broker.close();
        central.close();
    }

    private static String sentCustomerNumber() throws Exception {
        return MAPPER.readTree(central.last()).get("customerNumber").asText();
    }

    private static String sentGlobalId() throws Exception {
        return MAPPER.readTree(central.last()).path("globalCustomerId").asText(null);
    }

    @Test
    void sameMobileAtTwoBanksReachesCentralWithOneGlobalCustomerId() throws Exception {
        assertThat(scb.register("9841000001").status()).isEqualTo(200);
        String atScb = sentCustomerNumber(), gidScb = sentGlobalId();
        assertThat(nic.register("984 100 0001").status()).isEqualTo(200);      // same person, typed differently
        String atNic = sentCustomerNumber(), gidNic = sentGlobalId();

        assertThat(gidScb).isEqualTo(gidNic).matches("^9[6-8][0-9]{8}$").isNotEqualTo("9841000001");
        assertThat(atScb).as("customerNumber is each bank's own token").isNotEqualTo(atNic).isNotEqualTo(gidScb)
                .matches("^9[6-8][0-9]{8}$").isNotEqualTo("9841000001");
        assertThat(central.received).noneMatch(b -> b.contains("9841000001"));
        // the broker saw only blinded points and match tokens
        assertThat(broker.received).noneMatch(b -> b.contains("9841000001") || b.contains("984 100 0001"));

        // each bank still reveals the response to its own client module
        Agent.Reply back = nic.register("9841000001");
        assertThat(back.body().at("/data/customerNumber").asText()).as("NIC gets back the value as NIC stored it").isEqualTo("984 100 0001");
        assertThat(back.body().at("/data/globalCustomerId").asText()).as("the global ID is never revealed").isEqualTo(gidNic);
    }

    @Test
    void aCallerCannotSetTheGlobalCustomerId() throws Exception {
        Map<String, Object> body = new java.util.LinkedHashMap<>(Map.of("customerNumber", "9841000007", "bankCode", "NARBNPKA",
                "firstName", "Ram", "globalCustomerId", "9600000000"));
        assertThat(scb.post("/v4/customer/registration", body, Map.of()).status()).isEqualTo(200);
        assertThat(sentGlobalId()).as("replaced by the agent's own").isNotEqualTo("9600000000").isEqualTo(scb.globalId("MOBILE", "9841000007"));

        int before = central.received.size();
        Agent.Reply refused = scb.post("/v4/customer/registration", Map.of("bankCode", "NARBNPKA", "globalCustomerId", "9600000000"), Map.of());
        assertThat(refused.status()).as("no customerNumber beside it to derive it from").isEqualTo(400);
        assertThat(central.received).hasSize(before);
    }

    @Test
    void aGlobalIdThatEqualsAnotherCustomersBankTokenIsNotRevealedAsTheirNumber() throws Exception {
        scb.register("9841000008");
        String someonesToken = sentCustomerNumber();          // a real bank token at SCB, revealable
        Agent.Reply r = scb.post("/v4/customer/echo", Map.of("note", "x", "globalCustomerId", someonesToken), Map.of());
        // the caller may not send it at all (400); and in a response from central it is left as it is
        assertThat(r.status()).isEqualTo(400);
        central.reply = "{\"data\":{\"globalCustomerId\":\"" + someonesToken + "\",\"customerNumber\":\"" + someonesToken + "\"}}";
        try {
            Agent.Reply back = scb.post("/v4/customer/get", Map.of("note", "x"), Map.of());
            assertThat(back.body().at("/data/customerNumber").asText()).isEqualTo("9841000008");
            assertThat(back.body().at("/data/globalCustomerId").asText()).isEqualTo(someonesToken);
        } finally {
            central.reply = null;
        }
    }

    @Test
    void differentPeopleGetDifferentTokens_andOtherFieldsStayBankLocal() throws Exception {
        scb.register("9841000002");
        String a = sentCustomerNumber();
        String accountAtScb = MAPPER.readTree(central.last()).get("accountNumber").asText();
        scb.register("9841000003");
        String b = sentCustomerNumber();
        nic.register("9841000002");
        String accountAtNic = MAPPER.readTree(central.last()).get("accountNumber").asText();

        assertThat(a).isNotEqualTo(b);
        assertThat(accountAtScb).as("only MOBILE is matched across banks").isNotEqualTo(accountAtNic);
    }

    @Test
    void brokerDown_newCustomerIsRefusedAndNothingReachesCentral_knownCustomerStillWorks() throws Exception {
        scb.register("9841000004");
        int before = central.received.size();
        broker.down = true;
        try {
            Agent.Reply refused = scb.register("9841000005");
            assertThat(refused.status()).isEqualTo(503);
            assertThat(refused.body().get("code").asInt()).isEqualTo(50);
            assertThat(central.received).hasSize(before);
            assertThat(scb.register("9841000004").status()).as("already stored: no broker call needed").isEqualTo(200);
        } finally {
            broker.down = false;
        }
        assertThat(scb.register("9841000005").status()).isEqualTo(200);
    }

    @Test
    void agentApiTokenizeAlsoReturnsTheGlobalCustomerId() throws Exception {
        assertThat(scb.globalId("MOBILE", "9841000006")).isNotNull().isEqualTo(nic.globalId("MOBILE", "9841000006"));
        assertThat(scb.tokenize("MOBILE", "9841000006")).isNotEqualTo(nic.tokenize("MOBILE", "9841000006"));
        assertThat(scb.globalId("EMAIL", "a@b.co")).as("only MOBILE is matched across banks").isNull();
        assertThat(scb.post("/agent/tokenize", Map.of("type", "MOBILE", "value", "9841000006"), Map.of()).status()).isEqualTo(401);
    }
}
