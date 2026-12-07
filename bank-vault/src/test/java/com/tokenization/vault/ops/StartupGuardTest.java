package com.tokenization.vault.ops;

import com.tokenization.vault.config.VaultProperties;
import com.tokenization.vault.config.VaultProperties.Client;
import com.tokenization.vault.config.VaultProperties.Keys;
import com.tokenization.vault.config.VaultProperties.OpenBao;
import com.tokenization.vault.config.VaultProperties.Role;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class StartupGuardTest {

    private static final String OWN_KEY_HASH = "a".repeat(64);

    private static VaultProperties props(String provider, String baoAddress, String clientHash) {
        OpenBao bao = new OpenBao(baoAddress, "t", "secret", "bank-vault", Duration.ofMinutes(5), Duration.ofSeconds(5), null, null);
        return new VaultProperties("SCB", new Keys(provider, false, null, bao),
                List.of(new Client("agent", clientHash, Set.of(Role.TOKENIZE, Role.REVEAL))), Map.of(), null);
    }

    @Test
    void everyProductionProblemIsListed() {
        MockEnvironment env = new MockEnvironment();
        StartupGuard guard = new StartupGuard(props("local", "http://bao:8200", StartupGuard.DEV_KEY_HASHES.iterator().next()),
                null, env, "jdbc:h2:mem:x");
        assertThat(guard.productionProblems()).hasSize(6).anySatisfy(p -> assertThat(p).contains("PostgreSQL"))
                .anySatisfy(p -> assertThat(p).contains("openbao"))
                .anySatisfy(p -> assertThat(p).contains("https://"))
                .anySatisfy(p -> assertThat(p).contains("TLS is off"))
                .anySatisfy(p -> assertThat(p).contains("TLS_CLIENT_AUTH=need"))
                .anySatisfy(p -> assertThat(p).contains("published development key"));
    }

    @Test
    void aCompleteProductionSetupPasses() {
        MockEnvironment env = new MockEnvironment()
                .withProperty("server.ssl.enabled", "true").withProperty("server.ssl.client-auth", "need");
        StartupGuard guard = new StartupGuard(props("openbao", "https://bao:8200", OWN_KEY_HASH), null, env, "jdbc:postgresql://db/vault");
        assertThat(guard.productionProblems()).isEmpty();
    }
}
