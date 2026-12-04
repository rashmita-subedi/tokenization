package com.tokenization.tokenbroker.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Broker settings. application.yml maps the Node broker's environment variables onto these
 * (BANKS_FILE, DB_FILE, KEY_PROVIDER, KEY_FILE, MASTER_KEY, BAO_ADDR, BAO_TOKEN, BAO_MOUNT, BAO_PATH).
 */
@ConfigurationProperties("broker")
public record BrokerProperties(
        @DefaultValue("config/banks.json") String banksFile,
        @DefaultValue("data/registry.db") String dbFile,
        @DefaultValue("file") String keyProvider,
        @DefaultValue("data/oprf-key.wrapped.json") String keyFile,
        String masterKey,
        @DefaultValue OpenBao openbao) {

    public record OpenBao(String addr, String token, @DefaultValue("secret") String mount, @DefaultValue("token-broker") String path) { }
}
