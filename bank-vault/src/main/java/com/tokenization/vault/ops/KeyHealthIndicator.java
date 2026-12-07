package com.tokenization.vault.ops;

import com.tokenization.vault.crypto.KeyProvider;
import org.springframework.boot.actuate.health.Health;
import org.springframework.boot.actuate.health.HealthIndicator;
import org.springframework.stereotype.Component;

/** Reports DOWN when the keys cannot be read, so a load balancer stops sending traffic. Never shows key material. */
@Component("keys")
public class KeyHealthIndicator implements HealthIndicator {

    private final KeyProvider keys;

    public KeyHealthIndicator(KeyProvider keys) {
        this.keys = keys;
    }

    @Override
    public Health health() {
        try {
            keys.verify();
            return Health.up().build();
        } catch (Exception e) {
            return Health.down().withDetail("reason", "keys unavailable").build();
        }
    }
}
