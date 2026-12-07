package com.tokenization.vault.ops;

import com.tokenization.vault.config.VaultProperties.OpenBao;
import com.tokenization.vault.crypto.OpenBaoKeyProvider;

import java.time.Duration;
import java.util.Map;

/**
 * {@code java -jar bank-vault.jar init-keys}: creates this bank's first AES and HMAC keys for every PI type in OpenBao,
 * using the same environment as the prod profile: OPENBAO_ADDR, OPENBAO_TOKEN or OPENBAO_TOKEN_FILE (a token that may
 * write the secret), OPENBAO_CACERT, BANK_CODE (secret path bank-vault/BANK_CODE, or OPENBAO_PATH), OPENBAO_MOUNT.
 * Refuses to overwrite an existing secret. Exit 0 created, 1 already exists or failed, 2 missing settings.
 */
public final class InitKeysCommand {

    private InitKeysCommand() { }

    public static int run(Map<String, String> env) {
        String addr = env.get("OPENBAO_ADDR");
        String bank = env.get("BANK_CODE");
        String path = env.getOrDefault("OPENBAO_PATH", bank == null ? null : "bank-vault/" + bank);
        if (addr == null || addr.isBlank() || path == null) {
            System.err.println("Set OPENBAO_ADDR, BANK_CODE (or OPENBAO_PATH), and OPENBAO_TOKEN or OPENBAO_TOKEN_FILE.");
            return 2;
        }
        String mount = env.getOrDefault("OPENBAO_MOUNT", "secret");
        OpenBao cfg = new OpenBao(addr, env.get("OPENBAO_TOKEN"), mount, path, Duration.ofMinutes(5), Duration.ofSeconds(10),
                env.get("OPENBAO_TOKEN_FILE"), env.get("OPENBAO_CACERT"));
        try {
            if (!OpenBaoKeyProvider.initialize(cfg)) {
                System.err.println(mount + "/" + path + " already exists; refusing to overwrite the bank's keys.");
                return 1;
            }
            System.out.println("Created the first key version of every PI type at " + mount + "/" + path + ".");
            return 0;
        } catch (RuntimeException e) {
            System.err.println("Could not create the keys: " + e.getMessage());
            return 1;
        }
    }
}
