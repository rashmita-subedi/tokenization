package com.tokenization.tokenagent.ops;

import com.tokenization.tokenagent.broker.BrokerGateway;
import com.tokenization.tokenagent.store.PiStore;
import com.tokenization.tokenagent.token.PiType;
import com.tokenization.tokenagent.token.TokenErrors.TokenInUseException;
import com.tokenization.tokenagent.token.TokenErrors.TokenNotFoundException;
import org.springframework.stereotype.Component;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

/**
 * One-off step when cross-bank matching is switched on for a bank that already has customers: every stored value of
 * the type that has no global customer ID yet gets one, through the same blinded exchange as a new customer. The bank
 * token does not change, so central's customerNumber stays as it is. Each new pair is appended to a mapping file
 * (bank_token,global_customer_id) that central applies to its globalCustomerId column.
 *
 * <p>Safe to stop and run again: a value that already has its global customer ID is skipped (and not written again),
 * and the registry always gives the same ID for a value. Every assignment is also in the vault's audit (GLOBAL_ID).
 */
@Component
public class Backfill {

    /** {@code conflicts}: bank tokens whose global customer ID is held by another value at this bank (investigate). */
    public record Summary(int scanned, int alreadyGlobal, int assigned, int wouldAssign, List<String> conflicts, int gone) {
        public boolean complete() { return conflicts.isEmpty(); }
    }

    private static final int PAGE = 500;

    private final PiStore store;
    private final BrokerGateway broker;

    public Backfill(PiStore store, BrokerGateway broker) {
        this.store = store;
        this.broker = broker;
    }

    public Summary run(PiType type, Path mappingFile, boolean dryRun, PrintStream out) {
        if (!broker.handles(type)) {
            throw new IllegalStateException("Cross-bank matching is not on for " + type + ": set BROKER_ENABLED=true and agent.broker.types");
        }
        int[] counts = new int[5];            // scanned, alreadyGlobal, assigned, wouldAssign, gone
        List<String> conflicts = new ArrayList<>();
        try (BufferedWriter mapping = dryRun ? null : openMapping(mappingFile)) {
            String after = null;
            List<String> page;
            while (!(page = store.activeTokens(type, after, PAGE)).isEmpty()) {
                for (String token : page) {
                    counts[0]++;
                    assign(type, token, dryRun, mapping, counts, conflicts);
                }
                after = page.get(page.size() - 1);
                out.printf("  scanned %d, assigned %d, already had one %d, conflicts %d%n", counts[0], counts[2], counts[1], conflicts.size());
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot write the mapping file " + mappingFile + ": " + e.getMessage(), e);
        }
        return new Summary(counts[0], counts[1], counts[2], counts[3], conflicts, counts[4]);
    }

    private void assign(PiType type, String token, boolean dryRun, BufferedWriter mapping, int[] counts, List<String> conflicts)
            throws IOException {
        String value;
        try {
            value = store.revealForBackfill(token);
        } catch (TokenNotFoundException gone) {
            counts[4]++;                      // erased since the page was read
            return;
        }
        PiStore.Stored stored = store.lookup(type, value).orElse(null);
        if (stored == null || !stored.token().equals(token)) {
            counts[4]++;
            return;
        }
        if (stored.globalId() != null) {
            counts[1]++;
            return;
        }
        if (dryRun) {
            counts[3]++;
            return;
        }
        String global = broker.globalCustomerId(type, type.normalize(value));
        try {
            PiStore.StoreResult r = store.store(type, value, global);
            mapping.write(r.token() + "," + r.globalId());
            mapping.newLine();
            mapping.flush();
            counts[2]++;
        } catch (TokenInUseException busy) {
            conflicts.add(token);
        }
    }

    private static BufferedWriter openMapping(Path file) throws IOException {
        boolean fresh = !Files.exists(file) || Files.size(file) == 0;
        BufferedWriter w = Files.newBufferedWriter(file, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        if (fresh) {
            w.write("bank_token,global_customer_id");
            w.newLine();
            w.flush();
        }
        return w;
    }
}
