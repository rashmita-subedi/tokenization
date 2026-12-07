package com.tokenization.validation.ops;

import com.tokenization.validation.config.CentralProperties;
import com.tokenization.validation.config.DeploymentProperties;
import com.tokenization.validation.config.DeploymentProperties.Upstream;
import com.tokenization.validation.config.ValidationProperties;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.util.unit.DataSize;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Blocker 7 of ARCHITECTURE.md: this proxy forwards real PI, so production must say where to, and not bypass tokenization. */
class ProductionGuardTest {

    private static ValidationProperties validation(boolean echo, boolean validateEndpoint) {
        return new ValidationProperties(Map.of(), "^9[6-8][0-9]{8}$", Map.of(), "^[a-zA-Z0-9-]{1,30}$", "^.+@.+$",
                echo, DataSize.ofMegabytes(1), validateEndpoint, List.of());
    }

    private static CentralProperties central(String url) {
        return new CentralProperties(url, null, Duration.ofSeconds(5), Duration.ofSeconds(30));
    }

    private static final MockEnvironment TLS_ON = new MockEnvironment().withProperty("server.ssl.enabled", "true");

    @Test
    void everyProblemIsListed() {
        List<String> p = ProductionGuard.problems(new DeploymentProperties(true, Upstream.UNSET, false),
                central("http://central:8081"), validation(true, true), new MockEnvironment());
        assertThat(p).hasSize(5);
        assertThatThrownBy(() -> new ProductionGuard(new DeploymentProperties(true, Upstream.UNSET, false),
                central("http://central:8081"), validation(true, true), new MockEnvironment()))
                .hasMessageContaining("Refusing to start in production mode").hasMessageContaining("UPSTREAM=AGENT");
    }

    @Test
    void forwardingRealPiToCentralNeedsADeliberateChoice() {
        assertThat(ProductionGuard.problems(new DeploymentProperties(true, Upstream.CENTRAL, false),
                central("https://central"), validation(false, false), TLS_ON))
                .singleElement().asString().contains("bypassing tokenization");
        assertThat(ProductionGuard.problems(new DeploymentProperties(true, Upstream.CENTRAL, true),
                central("https://central"), validation(false, false), TLS_ON)).isEmpty();
    }

    @Test
    void inFrontOfTheAgentWithTlsPasses() {
        new ProductionGuard(new DeploymentProperties(true, Upstream.AGENT, false),
                central("https://agent.bank.local:8091"), validation(false, false), TLS_ON);
    }
}
