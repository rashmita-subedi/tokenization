package com.tokenization.vault.crypto;

import com.tokenization.vault.config.VaultProperties;
import com.tokenization.vault.domain.PiType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.Reader;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;

/**
 * DEV ONLY. Keys in a plain properties file, generated on first start.
 * Refuses to start unless vault.keys.allow-local=true, so it cannot be left switched on by accident.
 */
@Component
@ConditionalOnProperty(name = "vault.keys.provider", havingValue = "local")
public class LocalKeyProvider extends MapKeyProvider {

    private static final Logger log = LoggerFactory.getLogger(LocalKeyProvider.class);

    private final Path file;
    private final Map<String, String> keys = new ConcurrentHashMap<>();

    public LocalKeyProvider(VaultProperties props) {
        if (!props.keys().allowLocal()) {
            throw new IllegalStateException("vault.keys.provider=local is for development only. "
                    + "Set vault.keys.allow-local=true to confirm, or use provider=openbao.");
        }
        this.file = Path.of(props.keys().localFile() == null ? "./data/dev-keys.properties" : props.keys().localFile());
        load();
    }

    @Override
    protected Map<String, String> material() {
        return keys;
    }

    @Override
    public synchronized int rotate(PiType type) {
        int next = currentVersion(type) + 1;
        keys.put(type + ".v" + next, newKey());
        keys.put(type + ".current", String.valueOf(next));
        save();
        return next;
    }

    private void load() {
        try {
            if (Files.exists(file)) {
                Properties p = new Properties();
                try (Reader r = Files.newBufferedReader(file)) { p.load(r); }
                p.forEach((k, v) -> keys.put(k.toString(), v.toString()));
            }
            boolean changed = false;
            for (PiType type : PiType.values()) {
                if (!keys.containsKey(type + ".current")) {
                    keys.put(type + ".current", "1");
                    keys.put(type + ".v1", newKey());
                    keys.put(type + ".hmac", newKey());
                    changed = true;
                }
            }
            if (changed) {
                save();
                log.warn("Generated DEV keys at {}. Never use the local key provider in production.", file.toAbsolutePath());
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot load key file " + file, e);
        }
    }

    private void save() {
        try {
            if (file.getParent() != null) Files.createDirectories(file.getParent());
            Properties p = new Properties();
            p.putAll(keys);
            try (Writer w = Files.newBufferedWriter(file)) { p.store(w, "bank-vault DEV keys - keep secret"); }
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot write key file " + file, e);
        }
    }
}
