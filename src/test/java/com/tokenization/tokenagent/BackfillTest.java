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
 * Blocker 6 of ARCHITECTURE.md: a bank that already has customers under bank-local tokens switches cross-bank matching on.
 * The backfill moves every stored mobile to the broker's global token and writes the old -> new mapping for central.
 */
class BackfillTest {

    @TempDir Path dir;
    private final PrintStream quiet = new PrintStream(new ByteArrayOutputStream());

    @Test
    void embeddedVault_existingCustomersMoveToGlobalTokens_andMatchAnotherBank() throws Exception {
        try (FakeBroker broker = new FakeBroker(); FakeCentral central = new FakeCentral()) {
            String oldA, oldB;
            try (Agent before = Agent.embedded(dir.resolve("scb"), central.url())) {     // broker not enabled yet
                oldA = before.tokenize("MOBILE", "9843000001");
                oldB = before.tokenize("MOBILE", "9843000002");
                before.tokenize("EMAIL", "x@y.co");
            }
            Path mapping = dir.resolve("mapping.csv");
            try (Agent scb = Agent.embedded(dir.resolve("scb"), central.url(), Agent.broker(broker));
                 Agent nic = Agent.embedded(dir.resolve("nic"), central.url(), Agent.broker(broker))) {
                Backfill backfill = scb.ctx.getBean(Backfill.class);

                Backfill.Summary dry = backfill.run(PiType.MOBILE, null, true, quiet);
                assertThat(dry.wouldMove()).isEqualTo(2);
                assertThat(Files.exists(mapping)).isFalse();

                Backfill.Summary run = backfill.run(PiType.MOBILE, mapping, false, quiet);
                assertThat(run.moved()).isEqualTo(2);
                assertThat(run.complete()).isTrue();

                String newA = scb.tokenize("MOBILE", "9843000001"), newB = scb.tokenize("MOBILE", "9843000002");
                List<String> lines = Files.readAllLines(mapping);
                assertThat(lines.get(0)).isEqualTo("old_token,new_token");
                assertThat(lines.subList(1, lines.size())).containsExactlyInAnyOrder(oldA + "," + newA, oldB + "," + newB);
                assertThat(nic.tokenize("MOBILE", "9843000001")).as("another bank now matches").isEqualTo(newA);

                // running it again changes nothing and adds nothing to the mapping
                Backfill.Summary again = backfill.run(PiType.MOBILE, mapping, false, quiet);
                assertThat(again.moved()).isZero();
                assertThat(again.alreadyGlobal()).isEqualTo(2);
                assertThat(Files.readAllLines(mapping)).hasSize(3);
            }
        }
    }

    @Test
    void remoteVault_movesValuesInTheVault_andWaitsForABusyToken() throws Exception {
        try (FakeVault vault = new FakeVault(); FakeBroker broker = new FakeBroker(); FakeCentral central = new FakeCentral()) {
            List<String> base = List.of("--server.port=0", "--server.address=127.0.0.1", "--spring.jmx.enabled=false",
                    "--spring.datasource.url=jdbc:h2:mem:backfill-remote;DB_CLOSE_DELAY=-1",
                    "--agent.central.base-url=" + central.url(), "--agent.vault.mode=remote", "--agent.vault.url=" + vault.url(),
                    "--agent.vault.api-key=" + FakeVault.AGENT_KEY, "--agent.vault.admin-api-key=" + FakeVault.ADMIN_KEY,
                    "--agent.broker.enabled=true", "--agent.broker.url=" + broker.url(), "--agent.broker.api-key=" + FakeBroker.API_KEY);
            try (Agent agent = Agent.start(base)) {
                // X sits on a local token that sorts first; Y's local token happens to be X's global token. X can only
                // move once Y has moved out of the way, which the backfill must sort out by itself.
                String globalX = agent.ctx.getBean(com.tokenization.tokenagent.broker.BrokerGateway.class).globalToken(PiType.MOBILE, "9843000011");
                String localX = globalX.equals("9600000001") ? "9600000002" : "9600000001";
                vault.preload(PiType.MOBILE, "9843000011", localX);
                vault.preload(PiType.MOBILE, "9843000012", globalX);

                Path mapping = dir.resolve("remote.csv");
                Backfill.Summary run = agent.ctx.getBean(Backfill.class).run(PiType.MOBILE, mapping, false, quiet);
                assertThat(run.complete()).isTrue();
                assertThat(run.moved()).isEqualTo(2);

                String globalY = agent.tokenize("MOBILE", "9843000012");
                assertThat(agent.tokenize("MOBILE", "9843000011")).isEqualTo(globalX);
                // file order is the order central must apply: Y leaves globalX before X takes it
                assertThat(Files.readAllLines(mapping))
                        .containsExactly("old_token,new_token", globalX + "," + globalY, localX + "," + globalX);
            }
        }
    }
}
