package com.tokenization.tokenbroker.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.util.Map;

/**
 * Broker settings. application.yml maps the Node broker's environment variables onto these
 * (BANKS_FILE, DB_FILE, KEY_PROVIDER, KEY_FILE, MASTER_KEY, BAO_*), plus the Java broker's own
 * BROKER_PRODUCTION and ALLOW_PLAIN_HTTP (see {@link com.tokenization.tokenbroker.broker.ProductionGuard}).
 *
 * <p>Threshold OPRF (BROKER_MODE):
 * <ul>
 *   <li>{@code single} (default): one broker holds the whole OPRF key and the registry, as before</li>
 *   <li>{@code share}: one bank's share service. Holds only key share SHARE_INDEX, answers /oprf/evaluate with a proof,
 *       issues no tokens. SHARES_FILE (optional) makes it check its share against the published directory at start-up.</li>
 *   <li>{@code registry}: the token registry only (/token/issue). Holds no key at all; SHARES_FILE (required) gives the
 *       group public key the registry is bound to.</li>
 * </ul>
 */
@ConfigurationProperties("broker")
public record BrokerProperties(
        @DefaultValue("config/banks.json") String banksFile,
        @DefaultValue("data/registry.db") String dbFile,
        @DefaultValue("file") String keyProvider,
        @DefaultValue("data/oprf-key.wrapped.json") String keyFile,
        String masterKey,
        @DefaultValue OpenBao openbao,
        @DefaultValue("false") boolean production,
        @DefaultValue("false") boolean allowPlainHttp,
        @DefaultValue("single") String mode,
        @DefaultValue("0") int shareIndex,
        String sharesFile) {

    @ConstructorBinding
    public BrokerProperties { }

    /** Single-key broker (the settings before threshold mode existed). */
    public BrokerProperties(String banksFile, String dbFile, String keyProvider, String keyFile, String masterKey, OpenBao openbao,
                            boolean production, boolean allowPlainHttp) {
        this(banksFile, dbFile, keyProvider, keyFile, masterKey, openbao, production, allowPlainHttp, "single", 0, null);
    }

    /**
     * OpenBao / Vault. Authenticate with exactly one of: token, tokenFile (e.g. written by an OpenBao agent), or AppRole
     * (roleId + secretId or secretIdFile). caCert is a PEM file of CA certificates to trust for addr (blank: JVM default).
     */
    public record OpenBao(String addr, String token, @DefaultValue("secret") String mount, @DefaultValue("token-broker") String path,
                          String tokenFile, String roleId, String secretId, String secretIdFile, String caCert) {

        /** Token authentication only. */
        public static OpenBao withToken(String addr, String token, String mount, String path) {
            return new OpenBao(addr, token, mount, path, null, null, null, null, null);
        }
    }

    /** Development settings with the given key provider; production checks off. */
    public static BrokerProperties of(String banksFile, String dbFile, String keyProvider, String keyFile, String masterKey, OpenBao openbao) {
        return new BrokerProperties(banksFile, dbFile, keyProvider, keyFile, masterKey, openbao, false, false);
    }

    /** The settings the command-line tools read from the same environment variables as the broker. */
    public static BrokerProperties fromEnv(Map<String, String> env) {
        return new BrokerProperties(
                env.getOrDefault("BANKS_FILE", "config/banks.json"), env.getOrDefault("DB_FILE", "data/registry.db"),
                env.getOrDefault("KEY_PROVIDER", "file"), env.getOrDefault("KEY_FILE", "data/oprf-key.wrapped.json"), env.get("MASTER_KEY"),
                new OpenBao(env.get("BAO_ADDR"), env.get("BAO_TOKEN"), env.getOrDefault("BAO_MOUNT", "secret"),
                        env.getOrDefault("BAO_PATH", "token-broker"), env.get("BAO_TOKEN_FILE"), env.get("BAO_ROLE_ID"),
                        env.get("BAO_SECRET_ID"), env.get("BAO_SECRET_ID_FILE"), env.get("BAO_CACERT")),
                false, false, env.getOrDefault("BROKER_MODE", "single"), Integer.parseInt(env.getOrDefault("SHARE_INDEX", "0")),
                env.get("SHARES_FILE"));
    }
}
