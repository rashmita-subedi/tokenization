package com.tokenization.tokenbroker.tools;

import com.tokenization.tokenbroker.keys.WrappedFileKeyProvider;
import com.tokenization.tokenbroker.oprf.P256Oprf;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;

/**
 * {@code init-key}
 * <ul>
 *   <li>file provider: creates data/oprf-key.wrapped.json (or KEY_FILE) encrypted under MASTER_KEY; refuses to overwrite</li>
 *   <li>{@code --print-openbao}: prints a new key as hex and the command to store it in OpenBao (shown once)</li>
 * </ul>
 * Never regenerate the key on a live system: every match token, and so every cross-bank link, would change.
 */
public final class InitKeyCommand {

    private InitKeyCommand() { }

    public static int run(String[] args, Map<String, String> env) {
        try {
            if (Arrays.asList(args).contains("--print-openbao")) {
                System.out.println("Run on the OpenBao host (then clear your terminal history):");
                System.out.println("  bao kv put secret/token-broker oprf_private_key_hex=" + HexFormat.of().formatHex(P256Oprf.generatePrivateKey()));
                return 0;
            }
            Path file = Path.of(env.getOrDefault("KEY_FILE", "data/oprf-key.wrapped.json"));
            if (Files.exists(file)) {
                System.err.println(file + " already exists; refusing to overwrite the OPRF key.");
                return 1;
            }
            new WrappedFileKeyProvider(file, env.get("MASTER_KEY")).privateKey(true);
            System.out.println("OPRF key created at " + file + " (encrypted under MASTER_KEY). Back up the file and the master key separately.");
            return 0;
        } catch (RuntimeException e) {
            System.err.println(e.getMessage());
            return 1;
        }
    }
}
