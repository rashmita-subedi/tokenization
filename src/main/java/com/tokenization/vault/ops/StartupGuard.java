package com.tokenization.vault.ops;

import com.tokenization.vault.config.VaultProperties;
import com.tokenization.vault.crypto.KeyProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

import java.util.HashSet;
import java.util.Set;

/** Refuses to start with an unsafe or incomplete configuration, instead of failing later on a customer request. */
@Component
public class StartupGuard implements ApplicationRunner {

    private final VaultProperties props;
    private final KeyProvider keys;
    private final Environment env;
    private final String datasourceUrl;

    public StartupGuard(VaultProperties props, KeyProvider keys, Environment env,
                        @Value("${spring.datasource.url:}") String datasourceUrl) {
        this.props = props;
        this.keys = keys;
        this.env = env;
        this.datasourceUrl = datasourceUrl;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (props.bankCode() == null || props.bankCode().isBlank()) {
            throw new IllegalStateException("vault.bank-code is required");
        }
        keys.verify();
        Set<String> ids = new HashSet<>();
        props.clients().forEach(c -> {
            if (c.id() == null || c.keySha256() == null || !c.keySha256().matches("(?i)[0-9a-f]{64}")) {
                throw new IllegalStateException("Each vault.clients entry needs an id and a 64-hex keySha256");
            }
            if (!ids.add(c.id())) throw new IllegalStateException("Duplicate client id: " + c.id());
        });
        if (props.clients().isEmpty()) throw new IllegalStateException("No vault.clients configured");

        if (env.acceptsProfiles(Profiles.of("prod"))) {
            if (datasourceUrl.startsWith("jdbc:h2")) throw new IllegalStateException("The prod profile requires PostgreSQL, not H2");
            if ("local".equals(props.keys().provider())) throw new IllegalStateException("The prod profile requires an external key provider (openbao)");
        }
    }
}
