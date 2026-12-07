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
 * Blocker 1 of ARCHITECTURE.md: two banks, each with its own agent, vault and keys, send central the SAME token for the
 * same mobile number, through the broker's blinded exchange, without the broker ever seeing the number.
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

    @Test
    void sameMobileAtTwoBanksReachesCentralAsOneToken() throws Exception {
        assertThat(scb.register("9841000001").status()).isEqualTo(200);
        String atScb = sentCustomerNumber();
        assertThat(nic.register("984 100 0001").status()).isEqualTo(200);      // same person, typed differently
        String atNic = sentCustomerNumber();

        assertThat(atScb).isEqualTo(atNic).matches("^9[6-8][0-9]{8}$").isNotEqualTo("9841000001");
        assertThat(central.received).noneMatch(b -> b.contains("9841000001"));
        // the broker saw only blinded points and match tokens
        assertThat(broker.received).noneMatch(b -> b.contains("9841000001") || b.contains("984 100 0001"));

        // each bank still reveals the response to its own client module
        assertThat(nic.register("9841000001").body().at("/data/customerNumber").asText()).as("NIC gets back the value as NIC stored it").isEqualTo("984 100 0001");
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
    void agentApiTokenizeAlsoUsesTheGlobalToken() throws Exception {
        assertThat(scb.tokenize("MOBILE", "9841000006")).isEqualTo(nic.tokenize("MOBILE", "9841000006"));
        assertThat(scb.tokenize("EMAIL", "a@b.co")).isNotEqualTo(nic.tokenize("EMAIL", "a@b.co"));
        assertThat(scb.post("/agent/tokenize", Map.of("type", "MOBILE", "value", "9841000006"), Map.of()).status()).isEqualTo(401);
    }
}
