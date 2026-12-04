package com.tokenization.tokenbroker.broker;

import com.tokenization.tokenbroker.config.BrokerProperties;
import com.tokenization.tokenbroker.keys.KeyProvider;
import com.tokenization.tokenbroker.keys.KeyProviders;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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

    @Bean
    public KeyProvider keyProvider(BrokerProperties props) {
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

    @Bean
    public TokenRegistry tokenRegistry(HikariDataSource registryDataSource) {
        return new TokenRegistry(new JdbcTemplate(registryDataSource));
    }
}
