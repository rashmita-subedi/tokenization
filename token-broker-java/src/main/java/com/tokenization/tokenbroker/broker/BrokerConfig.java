package com.tokenization.tokenbroker.broker;

import com.tokenization.tokenbroker.config.BrokerProperties;
import com.tokenization.tokenbroker.client.ShareDirectory;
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
import java.util.Arrays;
import java.util.HexFormat;

@Configuration
@EnableConfigurationProperties(BrokerProperties.class)
public class BrokerConfig {

    private static final Logger log = LoggerFactory.getLogger(BrokerConfig.class);

    /**
     * Runs the deployment checks first, so an unsafe configuration fails before any key is loaded; then loads the key
     * (single), the key share (share) or no key at all (registry). Never creates a key.
     */
    @Bean
    public OprfRole oprfRole(BrokerProperties props, ServerProperties server, BankDirectory banks) {
        ProductionGuard.check(props, server.getAddress(), server.getSsl(), banks);
        if (props.production()) log.info("token broker: production mode checks passed (TLS, mTLS, OpenBao, pinned bank certificates)");
        OprfRole.Mode mode = OprfRole.Mode.parse(props.mode());
        switch (mode) {
            case REGISTRY -> {
                ShareDirectory dir = ShareDirectory.load(Path.of(props.sharesFile()));
                log.info("token broker: registry mode, no OPRF key loaded; threshold {} of {} share services ({})", dir.threshold(),
                        dir.members().size(), String.join(", ", dir.members().stream().map(ShareDirectory.Member::bank).toList()));
                return new OprfRole(mode, null, 0, dir.fingerprint());
            }
            case SHARE -> {
                P256Oprf.Server share = new P256Oprf.Server(KeyProviders.create(props).privateKey());
                if (props.sharesFile() != null && !props.sharesFile().isBlank()) {
                    ShareDirectory dir = ShareDirectory.load(Path.of(props.sharesFile()));
                    ShareDirectory.Member me = dir.member(props.shareIndex()).orElseThrow(() -> new IllegalStateException(
                            "SHARE_INDEX " + props.shareIndex() + " is not in the share directory " + props.sharesFile()));
                    if (!Arrays.equals(me.publicShare(), share.publicKey())) {
                        throw new IllegalStateException("The loaded key share is not share " + props.shareIndex() + " (" + me.bank()
                                + ") of the share directory: wrong share, wrong SHARE_INDEX or wrong OpenBao path.");
                    }
                    log.info("token broker: share mode, key share {} of bank {} matches the share directory (threshold {} of {})",
                            props.shareIndex(), me.bank(), dir.threshold(), dir.members().size());
                } else {
                    log.info("token broker: share mode, key share {} (public share {})", props.shareIndex(),
                            HexFormat.of().formatHex(share.publicKey()));
                }
                return new OprfRole(mode, share, props.shareIndex(), share.fingerprint());
            }
            default -> {
                P256Oprf.Server key = new P256Oprf.Server(KeyProviders.create(props).privateKey());
                return new OprfRole(mode, key, 0, key.fingerprint());
            }
        }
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

    /**
     * Refuses to start when the loaded OPRF key is not the one this registry was built with. In registry mode the
     * fingerprint comes from the group public key, which equals the whole key's fingerprint: an existing single-key
     * registry.db can be reused unchanged after the key is split.
     */
    @Bean
    public TokenRegistry tokenRegistry(HikariDataSource registryDataSource, OprfRole role) {
        TokenRegistry registry = new TokenRegistry(new JdbcTemplate(registryDataSource));
        String fp = role.fingerprint();
        switch (registry.bindKeyFingerprint(fp)) {
            case MATCHED -> log.info("token broker: OPRF key fingerprint {} matches the registry", TokenRegistry.abbreviate(fp));
            case RECORDED_NEW -> log.info("token broker: new registry bound to OPRF key fingerprint {}", TokenRegistry.abbreviate(fp));
            case RECORDED_LEGACY -> log.warn("token broker: existing registry had no key fingerprint; bound it to the loaded key {}. "
                    + "Check that this is the key the registry was built with (a known customer must keep its token).", TokenRegistry.abbreviate(fp));
        }
        return registry;
    }
}
