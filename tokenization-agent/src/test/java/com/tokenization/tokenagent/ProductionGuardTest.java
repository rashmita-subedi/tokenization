package com.tokenization.tokenagent;

import com.tokenization.tokenagent.support.Agent;
import com.tokenization.tokenbroker.client.ShareDirectory;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.tokenization.tokenbroker.oprf.ThresholdOprf;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Blockers 3 and 4 of ARCHITECTURE.md: production mode will not start without TLS, mTLS, the vault and the broker. */
class ProductionGuardTest {

    @TempDir Path dir;

    @Test
    void productionModeListsEverythingThatIsMissing() {
        assertThatThrownBy(() -> Agent.start(List.of("--server.port=0", "--spring.jmx.enabled=false",
                "--spring.datasource.url=jdbc:h2:mem:guard;DB_CLOSE_DELAY=-1",
                "--agent.keys.local-file=" + dir.resolve("k.properties"), "--agent.production=true")))
                .rootCause()
                .hasMessageContaining("Refusing to start in production mode")
                .hasMessageContaining("TLS_ENABLED=true")
                .hasMessageContaining("TLS_CLIENT_AUTH=need")
                .hasMessageContaining("VAULT_MODE=remote")
                .hasMessageContaining("BROKER_ENABLED=true")
                .hasMessageContaining("CENTRAL_URL must be https://")
                .hasMessageContaining("published development key");
    }

    @Test
    void plainHttpToAnotherMachineIsRefusedEvenInDevelopment() {
        assertThatThrownBy(() -> Agent.start(List.of("--server.port=0", "--spring.jmx.enabled=false",
                "--spring.datasource.url=jdbc:h2:mem:guard2;DB_CLOSE_DELAY=-1",
                "--agent.vault.mode=remote", "--agent.vault.url=http://vault.bank.example:8093", "--agent.vault.api-key=k")))
                .rootCause().hasMessageContaining("agent.vault.url must be https://");
        assertThatThrownBy(() -> Agent.start(List.of("--server.port=0", "--spring.jmx.enabled=false",
                "--spring.datasource.url=jdbc:h2:mem:guard3;DB_CLOSE_DELAY=-1",
                "--agent.keys.local-file=" + dir.resolve("k.properties"),
                "--agent.broker.enabled=true", "--agent.broker.url=http://broker.example:8095", "--agent.broker.api-key=k")))
                .rootCause().hasMessageContaining("agent.broker.url must be https://");
    }
    private List<String> production(String db, String... extra) {
        List<String> a = new ArrayList<>(List.of("--server.port=0", "--spring.jmx.enabled=false",
                "--spring.datasource.url=jdbc:h2:mem:" + db + ";DB_CLOSE_DELAY=-1",
                "--agent.keys.local-file=" + dir.resolve(db + ".properties"), "--agent.production=true",
                "--agent.broker.enabled=true", "--agent.broker.url=https://registry.central.example:8095", "--agent.broker.api-key=k"));
        a.addAll(List.of(extra));
        return a;
    }

    /** A share directory whose share services run on the given hosts. */
    private Path shares(String... hosts) {
        List<ThresholdOprf.Share> s = ThresholdOprf.split(P256Oprf.generatePrivateKey(), 2, hosts.length);
        List<ShareDirectory.Member> members = new ArrayList<>();
        for (int i = 0; i < hosts.length; i++) {
            members.add(new ShareDirectory.Member(i + 1, "B" + (i + 1), "https://" + hosts[i] + ":8096", s.get(i).publicShare()));
        }
        Path f = dir.resolve("shares-" + System.nanoTime() + ".json");
        new ShareDirectory(1, 2, P256Oprf.publicKey(ThresholdOprf.recombineKey(s.subList(0, 2))), members).write(f);
        return f;
    }

    @Test
    void productionRefusesOneBrokerHoldingTheWholeKeyUnlessExplicitlyNeutral() {
        assertThatThrownBy(() -> Agent.start(production("single1")))
                .rootCause().hasMessageContaining("one broker would hold the whole OPRF key").hasMessageContaining("never by Central");
        assertThatThrownBy(() -> Agent.start(production("single2", "--agent.broker.allow-single-broker=true")))
                .rootCause().message().doesNotContain("one broker would hold the whole OPRF key");
    }

    @Test
    void productionRefusesAShareServiceOnTheRegistryHost() {
        Path ok = shares("share.scb.example", "share.nic.example", "share.b3.example");
        assertThatThrownBy(() -> Agent.start(production("thr1", "--agent.broker.shares-file=" + ok, "--agent.broker.share-api-keys=B1=k,B2=k,B3=k")))
                .rootCause().message().doesNotContain("one broker would hold").doesNotContain("runs on the registry's host");

        Path bad = shares("share.scb.example", "registry.central.example", "share.b3.example");
        assertThatThrownBy(() -> Agent.start(production("thr2", "--agent.broker.shares-file=" + bad, "--agent.broker.share-api-keys=B1=k,B2=k,B3=k")))
                .rootCause().hasMessageContaining("share service B2 runs on the registry's host registry.central.example");
    }
}
