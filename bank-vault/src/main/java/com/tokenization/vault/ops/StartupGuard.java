package com.tokenization.vault.ops;

import com.tokenization.vault.config.VaultProperties;
import com.tokenization.vault.crypto.KeyProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Refuses to start with an unsafe or incomplete configuration, instead of failing later on a customer request. */
@Component
public class StartupGuard implements ApplicationRunner {

    /** SHA-256 of the development keys published in application.yml and TEST.md. Never valid in production. */
    static final Set<String> DEV_KEY_HASHES = Set.of(
            "7dc64070c99877ff2edb6dbe1cd72f2fcca94335a6c2c31e015ded3a3a49c1d3",
            "8793906bcb3f02c83fc9585f77dda43e122fcc725d4db87a2bffb431399ebf95",
            "c23d21d6d9cc7b15520fd28c315eff87d7218ac466b37502fda79815064c17dd",
            "0f3d82e2867c742b246f5516aba1184ffb3cd75344382932e88edce6802bfa52");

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
            List<String> problems = productionProblems();
            if (!problems.isEmpty()) {
                throw new IllegalStateException("Refusing to start with the prod profile:\n  - " + String.join("\n  - ", problems));
            }
        }
    }

    /** Every reason this configuration is not fit for production, so an operator can fix them all in one go. */
    List<String> productionProblems() {
        List<String> p = new ArrayList<>();
        if (datasourceUrl.startsWith("jdbc:h2")) p.add("the prod profile requires PostgreSQL, not H2");
        if ("local".equals(props.keys().provider())) p.add("the prod profile requires an external key provider (openbao)");
        if (props.keys().openbao() != null && props.keys().openbao().address() != null
                && !props.keys().openbao().address().toLowerCase(Locale.ROOT).startsWith("https://")) {
            p.add("vault.keys.openbao.address must be https:// (the bank's keys would cross the network in clear)");
        }
        if (!env.getProperty("server.ssl.enabled", Boolean.class, false)) {
            p.add("TLS is off: set TLS_ENABLED=true with TLS_KEYSTORE (real PI and API keys would cross the network in clear)");
        }
        if (!"need".equalsIgnoreCase(env.getProperty("server.ssl.client-auth", "none"))) {
            p.add("client certificates are not required: set TLS_CLIENT_AUTH=need and TLS_TRUSTSTORE");
        }
        props.clients().stream()
                .filter(c -> c.keySha256() != null && DEV_KEY_HASHES.contains(c.keySha256().toLowerCase(Locale.ROOT)))
                .forEach(c -> p.add("client '" + c.id() + "' uses a published development key: configure vault.clients with your own keys"));
        return p;
    }
}
