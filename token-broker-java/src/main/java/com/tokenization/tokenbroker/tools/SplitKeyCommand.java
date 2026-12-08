package com.tokenization.tokenbroker.tools;

import com.tokenization.tokenbroker.client.ShareDirectory;
import com.tokenization.tokenbroker.config.BrokerProperties;
import com.tokenization.tokenbroker.keys.KeyProviders;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.tokenization.tokenbroker.oprf.ThresholdOprf;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * {@code split-key --threshold=T --member=BANK=URL [--member=BANK=URL ...] --out=DIR [--new]}
 *
 * <p>The key ceremony for threshold mode. Splits the broker's current OPRF key (read with the same KEY_PROVIDER / BAO_* /
 * MASTER_KEY settings as the broker) into one share per member, any T of which give the same match tokens as the whole
 * key, and writes:
 * <ul>
 *   <li>{@code DIR/shares.json}: the share directory (public: give it to every bank, every agent and the registry)</li>
 *   <li>{@code DIR/share-<i>-<BANK>.hex}: one SECRET share per bank. Hand each to its bank only, load it into that bank's
 *       OpenBao, then delete the file.</li>
 * </ul>
 * Members get indices 1..n in the order given. {@code --new} splits a freshly generated key instead (a new deployment;
 * every match token then differs from any earlier key's).
 *
 * <p>After the share services run, destroy the whole key in the single broker's OpenBao and its backups: from then on
 * nobody holds k. Whoever runs this command saw k, so run it as a witnessed ceremony.
 */
public final class SplitKeyCommand {

    private SplitKeyCommand() { }

    public static int run(String[] args, Map<String, String> env) {
        Integer threshold = null;
        Path out = null;
        boolean fresh = false;
        List<String[]> members = new ArrayList<>();
        for (String a : args) {
            if (a.startsWith("--threshold=")) threshold = parseInt(a.substring(12));
            else if (a.startsWith("--out=")) out = Path.of(a.substring(6));
            else if (a.equals("--new")) fresh = true;
            else if (a.startsWith("--member=") && a.indexOf('=', 9) > 9) {
                String m = a.substring(9);
                members.add(new String[]{m.substring(0, m.indexOf('=')), m.substring(m.indexOf('=') + 1)});
            } else {
                return usage("Unknown argument \"" + a + "\".");
            }
        }
        if (threshold == null || out == null || members.isEmpty()) return usage(null);
        if (Files.exists(out.resolve("shares.json"))) {
            System.err.println(out.resolve("shares.json") + " already exists; refusing to overwrite a share directory.");
            return 1;
        }

        byte[] key = null;
        try {
            key = fresh ? P256Oprf.generatePrivateKey() : KeyProviders.create(BrokerProperties.fromEnv(env)).privateKey();
            List<ThresholdOprf.Share> shares = ThresholdOprf.split(key, threshold, members.size());
            List<ShareDirectory.Member> directory = new ArrayList<>();
            for (ThresholdOprf.Share s : shares) {
                String[] m = members.get(s.index() - 1);
                directory.add(new ShareDirectory.Member(s.index(), m[0], m[1], s.publicShare()));
            }
            ShareDirectory dir = new ShareDirectory(1, threshold, P256Oprf.publicKey(key), directory);   // validates

            Files.createDirectories(out);
            dir.write(out.resolve("shares.json"));
            List<Path> secretFiles = new ArrayList<>();
            for (ThresholdOprf.Share s : shares) {
                Path f = out.resolve("share-" + s.index() + "-" + members.get(s.index() - 1)[0] + ".hex");
                Files.writeString(f, HexFormat.of().formatHex(s.secret()));
                try {
                    Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-------"));
                } catch (UnsupportedOperationException ignored) {
                    // Windows: rely on the directory ACL
                }
                secretFiles.add(f);
            }
            if (!ShareDirectory.load(out.resolve("shares.json")).fingerprint().equals(P256Oprf.fingerprint(key))) {
                throw new IllegalStateException("The written share directory does not match the key.");
            }

            System.out.println("Split " + (fresh ? "a NEW" : "the current") + " OPRF key into " + shares.size() + " shares, any "
                    + threshold + " of which give the same match tokens.");
            System.out.println("Key fingerprint (unchanged, the registry stays bound to it): " + dir.fingerprint());
            System.out.println("Share directory (public, give to every bank and the registry): " + out.resolve("shares.json"));
            for (int i = 0; i < shares.size(); i++) {
                String bank = members.get(i)[0];
                System.out.println("  SECRET share " + (i + 1) + " for " + bank + " only: " + secretFiles.get(i));
                System.out.println("      at " + bank + ": bao kv put secret/token-broker-share oprf_private_key_hex=$(cat <file>)"
                        + "  then delete the file; run its share service with BROKER_MODE=share SHARE_INDEX=" + (i + 1)
                        + " BAO_PATH=token-broker-share");
            }
            System.out.println("When the share services and the registry run: destroy the whole key in the old broker's OpenBao and backups.");
            return 0;
        } catch (IOException | RuntimeException e) {
            System.err.println("split-key failed: " + e.getMessage());
            return 1;
        } finally {
            if (key != null) Arrays.fill(key, (byte) 0);
        }
    }

    private static int usage(String problem) {
        if (problem != null) System.err.println(problem);
        System.err.println("Usage: split-key --threshold=T --member=BANK=URL --member=BANK=URL [...] --out=DIR [--new]");
        System.err.println("  e.g. split-key --threshold=2 --member=SCB=https://oprf.scb:8096 --member=NIC=https://oprf.nic:8096 "
                + "--member=B3=https://oprf.b3:8096 --out=ceremony");
        return 1;
    }

    private static Integer parseInt(String v) {
        try {
            return Integer.parseInt(v);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
