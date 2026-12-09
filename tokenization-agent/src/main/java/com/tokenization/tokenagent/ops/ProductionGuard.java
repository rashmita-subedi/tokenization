package com.tokenization.tokenagent.ops;

import com.tokenization.tokenagent.config.AgentProperties;
import com.tokenization.tokenagent.config.OutboundTls;
import com.tokenization.tokenbroker.client.ShareDirectory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Refuses to start an agent that would put real PI at risk. Runs while the application context is built, so the agent
 * never accepts a request with an unsafe configuration.
 *
 * <p>With agent.production=true (the prod profile sets it) every one of these must hold, and all failures are listed:
 * TLS on the agent's port with client certificates required; the remote bank vault over https; cross-bank matching on,
 * over https with this bank's client certificate; central over https; API clients configured, none with a published
 * development key.
 */
@Component
public class ProductionGuard {

    private static final Logger log = LoggerFactory.getLogger(ProductionGuard.class);

    /** SHA-256 of the development keys in application.yml and TESTING.md. Never valid in production. */
    static final Set<String> DEV_KEY_HASHES = Set.of(
            "ef475a19253b4782011e7c5a1282d37fb6d8911ead707b27167330447502298c",
            "776e56eabde3c45c11750bd31024c298579c19a6c521d1ecd931da9732abf926",
            "c7bc784139964b491f1d2f2c01f4baff3c52b1ed55bf728088a6977f04420376");

    public ProductionGuard(AgentProperties props, Environment env) {
        List<String> problems = problems(props, env);
        if (props.production()) {
            if (!problems.isEmpty()) {
                throw new IllegalStateException("Refusing to start in production mode:\n  - " + String.join("\n  - ", problems));
            }
            log.info("Production checks passed");
        } else if (!problems.isEmpty()) {
            log.warn("Development mode. Not fit for production because:\n  - {}", String.join("\n  - ", problems));
        }
    }

    static List<String> problems(AgentProperties props, Environment env) {
        List<String> p = new ArrayList<>();
        if (!env.getProperty("server.ssl.enabled", Boolean.class, false)) {
            p.add("TLS is off: set TLS_ENABLED=true and TLS_KEYSTORE (real PI would cross the bank network in clear)");
        }
        if (!"need".equalsIgnoreCase(env.getProperty("server.ssl.client-auth", "none"))) {
            p.add("client certificates are not required: set TLS_CLIENT_AUTH=need and TLS_TRUSTSTORE (the proxy paths have no other authentication)");
        }
        AgentProperties.Vault vault = props.vault();
        if (!vault.remote()) {
            p.add("the embedded vault is for development: set VAULT_MODE=remote with VAULT_URL of bank-vault");
        } else if (!OutboundTls.isHttps(vault.url())) {
            p.add("VAULT_URL must be https://");
        }
        AgentProperties.Broker broker = props.broker();
        if (!broker.enabled()) {
            p.add("cross-bank matching is off: set BROKER_ENABLED=true with BROKER_URL and BROKER_API_KEY");
        } else {
            if (!OutboundTls.isHttps(broker.url())) p.add("BROKER_URL must be https://");
            if (!broker.threshold() && !broker.allowSingleBroker()) {
                p.add("one broker would hold the whole OPRF key: whoever runs it (with the registry) could recover every mobile number by "
                        + "brute force. Set BROKER_SHARES_FILE (threshold mode: the key is shared among the banks, the registry at BROKER_URL "
                        + "holds none), or BROKER_ALLOW_SINGLE=true only for a broker run by a neutral party, never by Central");
            }
            if (broker.threshold()) {
                try {
                    ShareDirectory shares = ShareDirectory.load(Path.of(broker.sharesFile()));
                    shares.members().stream().filter(m -> !OutboundTls.isHttps(m.url()))
                            .forEach(m -> p.add("share service " + m.bank() + " in BROKER_SHARES_FILE must be https://"));
                    String registryHost = host(broker.url());
                    shares.members().stream().filter(m -> registryHost != null && !isLoopback(registryHost) && registryHost.equalsIgnoreCase(host(m.url())))
                            .forEach(m -> p.add("share service " + m.bank() + " runs on the registry's host " + registryHost
                                    + ": the registry's operator must not run a share service (it would hold a key share and the registry)"));
                } catch (IllegalArgumentException e) {
                    p.add("BROKER_SHARES_FILE: " + e.getMessage());
                }
            }
            if (broker.tls() == null || !broker.tls().hasKeyStore()) {
                p.add("no client certificate for the broker: set BROKER_TLS_KEYSTORE (the broker requires mTLS in production)");
            }
        }
        String central = props.central() == null ? null : props.central().baseUrl();
        if (!OutboundTls.isHttps(central)) p.add("CENTRAL_URL must be https://");
        if (props.clients().isEmpty()) p.add("no agent.clients configured: nobody could call /agent/**");
        props.clients().stream()
                .filter(c -> c.keySha256() != null && DEV_KEY_HASHES.contains(c.keySha256().toLowerCase(Locale.ROOT)))
                .forEach(c -> p.add("agent.clients '" + c.id() + "' uses a published development key: configure your own keys"));
        return p;
    }

    /** Test set-ups run everything on one machine; real deployments never use loopback addresses between organisations. */
    private static boolean isLoopback(String host) {
        return host.equals("localhost") || host.startsWith("127.") || host.equals("[::1]") || host.equals("::1");
    }

    /** Host of a URL, lower case; null when there is none. */
    private static String host(String url) {
        try {
            String h = url == null ? null : java.net.URI.create(url.trim()).getHost();
            return h == null ? null : h.toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
