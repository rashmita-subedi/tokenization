package com.tokenization.tokenagent;

import com.tokenization.tokenagent.ops.Backfill;
import com.tokenization.tokenagent.support.Agent;
import com.tokenization.tokenagent.support.FakeBroker;
import com.tokenization.tokenagent.support.FakeCentral;
import com.tokenization.tokenagent.support.FakeVault;
import com.tokenization.tokenagent.token.PiType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Blocker 6 of ARCHITECTURE.md: a bank that already has customers under bank-local tokens switches cross-bank matching
 * on. The backfill gives every stored mobile its global customer ID (the bank token stays) and writes the
 * bank_token,global_customer_id pairs central needs for its globalCustomerId column.
 */
class BackfillTest {

    @TempDir Path dir;
    private final PrintStream quiet = new PrintStream(new ByteArrayOutputStream());

    @Test
    void embeddedVault_existingCustomersGetTheirGlobalCustomerId_andMatchAnotherBank() throws Exception {
        try (FakeBroker broker = new FakeBroker(); FakeCentral central = new FakeCentral()) {
            String oldA, oldB;
            try (Agent before = Agent.embedded(dir.resolve("scb"), central.url())) {     // broker not enabled yet
                oldA = before.tokenize("MOBILE", "9843000001");
                oldB = before.tokenize("MOBILE", "9843000002");
                before.tokenize("EMAIL", "x@y.co");
                assertThat(before.globalId("MOBILE", "9843000001")).isNull();
            }
            Path mapping = dir.resolve("mapping.csv");
            try (Agent scb = Agent.embedded(dir.resolve("scb"), central.url(), Agent.broker(broker));
                 Agent nic = Agent.embedded(dir.resolve("nic"), central.url(), Agent.broker(broker))) {
                Backfill backfill = scb.ctx.getBean(Backfill.class);

                Backfill.Summary dry = backfill.run(PiType.MOBILE, null, true, quiet);
                assertThat(dry.wouldAssign()).isEqualTo(2);
                assertThat(Files.exists(mapping)).isFalse();

                Backfill.Summary run = backfill.run(PiType.MOBILE, mapping, false, quiet);
                assertThat(run.assigned()).isEqualTo(2);
                assertThat(run.complete()).isTrue();

                assertThat(scb.tokenize("MOBILE", "9843000001")).as("the bank token does not change").isEqualTo(oldA);
                String gidA = scb.globalId("MOBILE", "9843000001"), gidB = scb.globalId("MOBILE", "9843000002");
                List<String> lines = Files.readAllLines(mapping);
                assertThat(lines.get(0)).isEqualTo("bank_token,global_customer_id");
                assertThat(lines.subList(1, lines.size())).containsExactlyInAnyOrder(oldA + "," + gidA, oldB + "," + gidB);
                assertThat(nic.globalId("MOBILE", "9843000001")).as("another bank now matches").isEqualTo(gidA);

                // running it again changes nothing and adds nothing to the mapping
                Backfill.Summary again = backfill.run(PiType.MOBILE, mapping, false, quiet);
                assertThat(again.assigned()).isZero();
                assertThat(again.alreadyGlobal()).isEqualTo(2);
                assertThat(Files.readAllLines(mapping)).hasSize(3);
            }
        }
    }

    @Test
    void remoteVault_assignsInTheVault_andAKnownCustomerWithoutAnIdGetsItOnItsNextRequest() throws Exception {
        try (FakeVault vault = new FakeVault(); FakeBroker broker = new FakeBroker(); FakeCentral central = new FakeCentral()) {
            List<String> base = List.of("--server.port=0", "--server.address=127.0.0.1", "--spring.jmx.enabled=false",
                    "--spring.datasource.url=jdbc:h2:mem:backfill-remote;DB_CLOSE_DELAY=-1",
                    "--agent.central.base-url=" + central.url(), "--agent.vault.mode=remote", "--agent.vault.url=" + vault.url(),
                    "--agent.vault.api-key=" + FakeVault.AGENT_KEY, "--agent.vault.admin-api-key=" + FakeVault.ADMIN_KEY,
                    "--agent.broker.enabled=true", "--agent.broker.url=" + broker.url(), "--agent.broker.api-key=" + FakeBroker.API_KEY);
            try (Agent agent = Agent.start(base)) {
                vault.preload(PiType.MOBILE, "9843000011", "9600000001");
                vault.preload(PiType.MOBILE, "9843000012", "9600000002");

                Path mapping = dir.resolve("remote.csv");
                Backfill.Summary run = agent.ctx.getBean(Backfill.class).run(PiType.MOBILE, mapping, false, quiet);
                assertThat(run.complete()).isTrue();
                assertThat(run.assigned()).isEqualTo(2);
                String gidX = vault.globalIdOf("9600000001");
                assertThat(gidX).isNotNull().isEqualTo(agent.globalId("MOBILE", "9843000011"));
                assertThat(Files.readAllLines(mapping)).containsExactly("bank_token,global_customer_id",
                        "9600000001," + gidX, "9600000002," + vault.globalIdOf("9600000002"));

                // a customer stored before matching, not yet backfilled, gets its ID on its next request
                vault.preload(PiType.MOBILE, "9843000013", "9600000003");
                assertThat(agent.register("9843000013").status()).isEqualTo(200);
                assertThat(central.last()).contains("\"customerNumber\":\"9600000003\"").contains("\"globalCustomerId\":\"" + vault.globalIdOf("9600000003") + "\"");
            }
        }
    }
}
