package com.tokenization.tokenbroker.broker;

import com.tokenization.tokenbroker.config.BrokerProperties;
import com.tokenization.tokenbroker.keys.KeyProvider;
import com.tokenization.tokenbroker.keys.KeyProviders;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.web.ServerProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.sqlite.SQLiteConfig;
import org.sqlite.SQLiteDataSource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

@Configuration
@EnableConfigurationProperties(BrokerProperties.class)
public class BrokerConfig {

    private static final Logger log = LoggerFactory.getLogger(BrokerConfig.class);

    /** Runs the deployment checks first, so an unsafe configuration fails before any key is loaded. */
    @Bean
    public KeyProvider keyProvider(BrokerProperties props, ServerProperties server, BankDirectory banks) {
        ProductionGuard.check(props, server.getAddress(), server.getSsl(), banks);
        if (props.production()) log.info("token broker: production mode checks passed (TLS, mTLS, OpenBao, pinned bank certificates)");
        return KeyProviders.create(props);
    }

    /** Loads the key once at start-up. The broker refuses to start without a key rather than creating one. */
    @Bean
    public P256Oprf.Server oprfServer(KeyProvider keyProvider) {
        return new P256Oprf.Server(keyProvider.privateKey());
    }

    @Bean
    public BankDirectory bankDirectory(BrokerProperties props) {
        BankDirectory banks = BankDirectory.load(Path.of(props.banksFile()));
        log.info("token broker banks: {}", String.join(", ", banks.codes()));
        return banks;
    }

    @Bean
    public RateLimiter rateLimiter() {
        return new RateLimiter();
    }

    /** SQLite in WAL mode behind a single pooled connection: writes are serialized, the unique constraints settle races. */
    @Bean(destroyMethod = "close")
    public HikariDataSource registryDataSource(BrokerProperties props) {
        Path db = Path.of(props.dbFile()).toAbsolutePath();
        try {
            Files.createDirectories(db.getParent());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        SQLiteConfig cfg = new SQLiteConfig();
        cfg.setJournalMode(SQLiteConfig.JournalMode.WAL);
        cfg.setBusyTimeout(10_000);
        SQLiteDataSource sqlite = new SQLiteDataSource(cfg);
        sqlite.setUrl("jdbc:sqlite:" + db);
        HikariConfig hc = new HikariConfig();
        hc.setDataSource(sqlite);
        hc.setMaximumPoolSize(1);
        hc.setPoolName("registry");
        return new HikariDataSource(hc);
    }

    /** Refuses to start when the loaded OPRF key is not the one this registry was built with. */
    @Bean
    public TokenRegistry tokenRegistry(HikariDataSource registryDataSource, P256Oprf.Server oprfServer) {
        TokenRegistry registry = new TokenRegistry(new JdbcTemplate(registryDataSource));
        String fp = oprfServer.fingerprint();
        switch (registry.bindKeyFingerprint(fp)) {
            case MATCHED -> log.info("token broker: OPRF key fingerprint {} matches the registry", TokenRegistry.abbreviate(fp));
            case RECORDED_NEW -> log.info("token broker: new registry bound to OPRF key fingerprint {}", TokenRegistry.abbreviate(fp));
            case RECORDED_LEGACY -> log.warn("token broker: existing registry had no key fingerprint; bound it to the loaded key {}. "
                    + "Check that this is the key the registry was built with (a known customer must keep its token).", TokenRegistry.abbreviate(fp));
        }
        return registry;
    }
}
