package com.tokenization.tokenbroker.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Broker settings. application.yml maps the Node broker's environment variables onto these
 * (BANKS_FILE, DB_FILE, KEY_PROVIDER, KEY_FILE, MASTER_KEY, BAO_*), plus the Java broker's own
 * BROKER_PRODUCTION and ALLOW_PLAIN_HTTP (see {@link com.tokenization.tokenbroker.broker.ProductionGuard}).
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
        @DefaultValue("false") boolean allowPlainHttp) {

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
}
