package com.tokenization.tokenagent;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenagent.support.Agent;
import com.tokenization.tokenagent.support.FakeBroker;
import com.tokenization.tokenagent.support.FakeCentral;
import com.tokenization.tokenagent.support.FakeVault;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Blocker 2 of ARCHITECTURE.md: in remote mode the agent stores and reveals through bank-vault and keeps nothing itself. */
class RemoteVaultTest {

    @TempDir static Path dir;
    static FakeVault vault;
    static FakeBroker broker;
    static FakeCentral central;
    static Agent agent;
    static final ObjectMapper MAPPER = new ObjectMapper();

    @BeforeAll
    static void start() throws Exception {
        vault = new FakeVault();
        broker = new FakeBroker();
        central = new FakeCentral();
        agent = Agent.start(List.of("--server.port=0", "--server.address=127.0.0.1", "--spring.jmx.enabled=false",
                "--spring.datasource.url=jdbc:h2:mem:remote-test;DB_CLOSE_DELAY=-1",
                "--agent.keys.local-file=" + dir.resolve("must-not-exist.properties"),
                "--agent.central.base-url=" + central.url(),
                "--agent.vault.mode=remote", "--agent.vault.url=" + vault.url(), "--agent.vault.api-key=" + FakeVault.AGENT_KEY,
                "--agent.broker.enabled=true", "--agent.broker.url=" + broker.url(), "--agent.broker.api-key=" + FakeBroker.API_KEY));
    }

    @AfterAll
    static void stop() {
        agent.close();
        vault.close();
        broker.close();
        central.close();
    }

    @Test
    void valuesAreStoredInTheVault_andTheAgentKeepsNoKeys() throws Exception {
        int before = vault.size();
        assertThat(agent.register("9842000001").status()).isEqualTo(200);
        String sent = MAPPER.readTree(central.last()).get("customerNumber").asText();
        assertThat(vault.size()).isGreaterThan(before);
        assertThat(Files.exists(dir.resolve("must-not-exist.properties"))).as("no local key file in remote mode").isFalse();
        // the response came back revealed, through the vault, under the response purpose
        assertThat(central.last()).doesNotContain("9842000001");
        assertThat(vault.reveals).anyMatch(r -> r.startsWith("CLIENT_RESPONSE ") && r.endsWith(" " + sent));
    }

    @Test
    void revealGoesThroughTheVaultWithTheActor() throws Exception {
        String token = agent.tokenize("MOBILE", "9842000002");
        Agent.Reply r = agent.post("/agent/reveal", Map.of("token", token, "purpose", "OTP"),
                Map.of("Authorization", "Bearer " + Agent.REVEAL_KEY, "X-Actor", "otp-job-7"));
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().get("value").asText()).isEqualTo("9842000002");
        assertThat(vault.reveals).contains("OTP sms-sender:otp-job-7 " + token);
        // purposes the agent allows but the vault does not are refused by the vault
        Agent.Reply refused = agent.post("/agent/reveal", Map.of("token", token, "purpose", "BANK_REPORT"),
                Map.of("Authorization", "Bearer " + Agent.REVEAL_KEY, "X-Actor", "report"));
        assertThat(refused.status()).isEqualTo(403);
    }

    @Test
    void keyRotationBelongsToTheVault() throws Exception {
        Agent.Reply r = agent.post("/agent/admin/rotate/MOBILE", Map.of(), Map.of("Authorization", "Bearer " + Agent.ADMIN_KEY));
        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body().get("message").asText()).contains("/v1/admin/keys/{type}/rotate");
    }

    @Test
    void vaultDown_nothingIsForwardedToCentral() throws Exception {
        int before = central.received.size();
        vault.down = true;
        try {
            Agent.Reply r = agent.register("9842000003");
            assertThat(r.status()).isEqualTo(503);
            assertThat(r.raw()).doesNotContain("9842000003");
            assertThat(central.received).hasSize(before);
        } finally {
            vault.down = false;
        }
    }
}
