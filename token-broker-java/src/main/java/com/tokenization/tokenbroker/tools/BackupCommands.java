package com.tokenization.tokenbroker.tools;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tokenization.tokenbroker.broker.TokenRegistry;
import com.tokenization.tokenbroker.config.BrokerProperties;
import com.tokenization.tokenbroker.keys.KeyProviders;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import org.sqlite.SQLiteConfig;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.Map;

/**
 * <pre>
 *   backup &lt;targetDir&gt;            consistent snapshot of the registry (safe while the broker runs) + banks.json + manifest
 *   verify-backup &lt;backupDir&gt;     restore drill: file hashes, SQLite integrity, row count and, when the key is configured,
 *                                that the key is the one the backup was made with
 * </pre>
 * The OPRF key is deliberately NOT in the backup: it must be backed up separately (OpenBao snapshot, or the wrapped key file
 * and MASTER_KEY kept apart), so that one stolen backup never holds both the registry and the key.
 */
public final class BackupCommands {

    static final String MANIFEST = "manifest.json";
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss'Z'").withZone(ZoneOffset.UTC);
    private static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    private BackupCommands() { }

    public static int backup(String[] args, Map<String, String> env) {
        if (args.length != 1) {
            System.err.println("Usage: java -jar token-broker.jar backup <targetDir>");
            return 1;
        }
        Path db = Path.of(env.getOrDefault("DB_FILE", "data/registry.db")).toAbsolutePath();
        Path banks = Path.of(env.getOrDefault("BANKS_FILE", "config/banks.json"));
        if (!Files.exists(db)) {
            System.err.println("No registry at " + db + " (set DB_FILE).");
            return 1;
        }
        Path out = Path.of(args[0]).resolve("token-broker-backup-" + STAMP.format(Instant.now())).toAbsolutePath();
        try {
            if (Files.exists(out)) throw new IOException(out + " already exists");
            Files.createDirectories(out);
            Path dbCopy = out.resolve("registry.db");
            try (Connection c = open(db, false); PreparedStatement st = c.prepareStatement("VACUUM INTO ?")) {
                st.setString(1, dbCopy.toString());   // one consistent snapshot, even while the broker is writing (WAL)
                st.execute();
            }
            ObjectNode manifest = JSON.createObjectNode();
            manifest.put("format", 1);
            manifest.put("createdAt", Instant.now().toString());
            manifest.put("sourceDb", db.toString());
            try (Connection c = open(dbCopy, true)) {
                manifest.put("registrySize", count(c));
                manifest.put("oprfKeyFingerprint", meta(c, TokenRegistry.KEY_FINGERPRINT));
            }
            ObjectNode files = manifest.putObject("files");
            files.put("registry.db", sha256(dbCopy));
            if (Files.exists(banks)) {
                Files.copy(banks, out.resolve("banks.json"));
                files.put("banks.json", sha256(out.resolve("banks.json")));
            } else {
                System.err.println("warning: no banks file at " + banks + " (set BANKS_FILE); backing up the registry only.");
            }
            JSON.writeValue(out.resolve(MANIFEST).toFile(), manifest);
            System.out.println("Backup written to " + out + " (" + manifest.path("registrySize").asLong() + " tokens).");
            System.out.println("The OPRF key is NOT included: back it up separately and never store it next to this backup.");
            return 0;
        } catch (IOException | SQLException e) {
            System.err.println("Backup failed: " + e.getMessage());
            return 1;
        }
    }

    public static int verify(String[] args, Map<String, String> env) {
        if (args.length != 1) {
            System.err.println("Usage: java -jar token-broker.jar verify-backup <backupDir>");
            return 1;
        }
        Path dir = Path.of(args[0]);
        boolean ok = true;
        try {
            JsonNode manifest = JSON.readTree(dir.resolve(MANIFEST).toFile());
            for (Iterator<Map.Entry<String, JsonNode>> it = manifest.path("files").fields(); it.hasNext(); ) {
                var f = it.next();
                Path p = dir.resolve(f.getKey());
                boolean same = Files.exists(p) && sha256(p).equals(f.getValue().asText());
                System.out.println((same ? "OK    " : "FAIL  ") + f.getKey() + (same ? " hash matches" : " is missing or changed"));
                ok &= same;
            }
            if (!ok) return 1;   // never open a database whose hash does not match
            try (Connection c = open(dir.resolve("registry.db"), true)) {
                String integrity;
                try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery("PRAGMA integrity_check")) {
                    integrity = rs.next() ? rs.getString(1) : "no answer";
                }
                boolean intact = "ok".equals(integrity);
                System.out.println((intact ? "OK    " : "FAIL  ") + "SQLite integrity check: " + integrity);
                long rows = count(c);
                boolean countOk = rows == manifest.path("registrySize").asLong(-1);
                System.out.println((countOk ? "OK    " : "FAIL  ") + "registry has " + rows + " tokens (manifest: " + manifest.path("registrySize").asText() + ")");
                ok &= intact && countOk;
            }
            String expected = manifest.path("oprfKeyFingerprint").asText(null);
            String loaded = configuredKeyFingerprint(env);
            if (expected == null) {
                System.out.println("WARN  backup has no key fingerprint (made from a registry the Java broker never started on)");
            } else if (loaded == null) {
                System.out.println("SKIP  key not checked: configure the key (KEY_PROVIDER=openbao + BAO_*, or MASTER_KEY + KEY_FILE) to check it");
            } else {
                boolean same = expected.equals(loaded);
                System.out.println((same ? "OK    " : "FAIL  ") + "configured OPRF key " + (same ? "is" : "is NOT") + " the key this backup was made with ("
                        + TokenRegistry.abbreviate(expected) + ")");
                ok &= same;
            }
        } catch (IOException | SQLException | RuntimeException e) {
            System.err.println("FAIL  " + e.getMessage());
            return 1;
        }
        System.out.println(ok ? "Backup verified." : "Backup is NOT usable.");
        return ok ? 0 : 1;
    }

    /** Fingerprint of the key the environment points at, or null when no key is configured. */
    static String configuredKeyFingerprint(Map<String, String> env) {
        String provider = env.getOrDefault("KEY_PROVIDER", "file");
        boolean configured = provider.equalsIgnoreCase("openbao") ? env.containsKey("BAO_ADDR") : env.containsKey("MASTER_KEY");
        if (!configured) return null;
        BrokerProperties p = new BrokerProperties(
                env.getOrDefault("BANKS_FILE", "config/banks.json"), env.getOrDefault("DB_FILE", "data/registry.db"), provider,
                env.getOrDefault("KEY_FILE", "data/oprf-key.wrapped.json"), env.get("MASTER_KEY"),
                new BrokerProperties.OpenBao(env.get("BAO_ADDR"), env.get("BAO_TOKEN"), env.getOrDefault("BAO_MOUNT", "secret"),
                        env.getOrDefault("BAO_PATH", "token-broker"), env.get("BAO_TOKEN_FILE"), env.get("BAO_ROLE_ID"),
                        env.get("BAO_SECRET_ID"), env.get("BAO_SECRET_ID_FILE"), env.get("BAO_CACERT")),
                false, false);
        return P256Oprf.fingerprint(KeyProviders.create(p).privateKey());
    }

    private static Connection open(Path db, boolean readOnly) throws SQLException {
        SQLiteConfig cfg = new SQLiteConfig();
        cfg.setBusyTimeout(10_000);
        cfg.setReadOnly(readOnly);
        return cfg.createConnection("jdbc:sqlite:" + db);
    }

    private static long count(Connection c) throws SQLException {
        try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM token_registry")) {
            return rs.next() ? rs.getLong(1) : 0;
        }
    }

    private static String meta(Connection c, String name) throws SQLException {
        try (PreparedStatement st = c.prepareStatement("SELECT value FROM broker_meta WHERE name = ?")) {
            st.setString(1, name);
            try (ResultSet rs = st.executeQuery()) {
                return rs.next() ? rs.getString(1) : null;
            }
        } catch (SQLException e) {
            return null;   // registry from the Node broker: no broker_meta table
        }
    }

    static String sha256(Path file) throws IOException {
        try (InputStream in = new DigestInputStream(Files.newInputStream(file), MessageDigest.getInstance("SHA-256"))) {
            in.transferTo(java.io.OutputStream.nullOutputStream());
            return HexFormat.of().formatHex(((DigestInputStream) in).getMessageDigest().digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
