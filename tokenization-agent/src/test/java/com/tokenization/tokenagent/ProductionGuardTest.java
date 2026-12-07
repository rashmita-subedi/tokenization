package com.tokenization.tokenagent;

import com.tokenization.tokenagent.support.Agent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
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
}
