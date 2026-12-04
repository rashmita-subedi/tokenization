package com.tokenization.tokenbroker.keys;

import com.tokenization.tokenbroker.config.BrokerProperties;

import java.nio.file.Path;
import java.util.Locale;

public final class KeyProviders {

    private KeyProviders() { }

    /** Chooses by broker.key-provider (env KEY_PROVIDER): file (default) or openbao. */
    public static KeyProvider create(BrokerProperties p) {
        String kind = p.keyProvider() == null || p.keyProvider().isBlank() ? "file" : p.keyProvider().toLowerCase(Locale.ROOT);
        return switch (kind) {
            case "file" -> new WrappedFileKeyProvider(Path.of(p.keyFile()), p.masterKey());
            case "openbao" -> {
                BrokerProperties.OpenBao b = p.openbao();
                yield new OpenBaoKeyProvider(b.addr(), b.token(), b.mount(), b.path());
            }
            default -> throw new IllegalArgumentException("Unknown KEY_PROVIDER \"" + kind + "\" (use file or openbao).");
        };
    }
}
