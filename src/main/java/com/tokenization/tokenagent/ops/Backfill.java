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
 * One-off migration when cross-bank matching is switched on for a bank that already has customers: every stored value
 * of the type is moved from its bank-local token to the broker's global token, and each move is appended to a mapping
 * file (old_token,new_token) that central must apply to its own data, in file order.
 *
 * <p>Safe to stop and run again: a value already on its global token is skipped, and the broker always gives the same
 * global token for a value. When a global token is still held by another value's bank-local token, that row is retried
 * after the others have moved. Every move is also in the bank vault's audit chain (action RETOKEN, detail "from old").
 */
@Component
public class Backfill {

    public record Summary(int scanned, int alreadyGlobal, int moved, int wouldMove, List<String> conflicts, int gone) {
        public boolean complete() { return conflicts.isEmpty(); }
    }

    private static final int PAGE = 500;
    private static final int CONFLICT_PASSES = 5;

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
        int[] counts = new int[5];            // scanned, alreadyGlobal, moved, wouldMove, gone
        List<String> conflicts = new ArrayList<>();
        try (BufferedWriter mapping = dryRun ? null : openMapping(mappingFile)) {
            String after = null;
            List<String> page;
            while (!(page = store.activeTokens(type, after, PAGE)).isEmpty()) {
                for (String token : page) {
                    counts[0]++;
                    move(type, token, dryRun, mapping, counts, conflicts);
                }
                after = page.get(page.size() - 1);
                out.printf("  scanned %d, moved %d, already global %d, waiting %d%n", counts[0], counts[2], counts[1], conflicts.size());
            }
            // A global token held by another row's local token frees up once that row has moved: try again.
            for (int pass = 0; pass < CONFLICT_PASSES && !conflicts.isEmpty() && !dryRun; pass++) {
                List<String> retry = new ArrayList<>(conflicts);
                conflicts.clear();
                for (String token : retry) move(type, token, false, mapping, counts, conflicts);
                if (conflicts.size() == retry.size()) break;     // no progress
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot write the mapping file " + mappingFile + ": " + e.getMessage(), e);
        }
        return new Summary(counts[0], counts[1], counts[2], counts[3], conflicts, counts[4]);
    }

    private void move(PiType type, String token, boolean dryRun, BufferedWriter mapping, int[] counts, List<String> conflicts)
            throws IOException {
        String global;
        try {
            global = broker.globalToken(type, type.normalize(store.revealForBackfill(token)));
        } catch (TokenNotFoundException gone) {
            counts[4]++;                      // erased or moved since the page was read
            return;
        }
        if (global.equals(token)) {
            counts[1]++;
            return;
        }
        if (dryRun) {
            counts[3]++;
            return;
        }
        try {
            if (store.retoken(token, global, "backfill")) {
                mapping.write(token + "," + global);
                mapping.newLine();
                mapping.flush();
                counts[2]++;
            } else {
                counts[1]++;
            }
        } catch (TokenInUseException busy) {
            conflicts.add(token);
        } catch (TokenNotFoundException gone) {
            counts[4]++;
        }
    }

    private static BufferedWriter openMapping(Path file) throws IOException {
        boolean fresh = !Files.exists(file) || Files.size(file) == 0;
        BufferedWriter w = Files.newBufferedWriter(file, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        if (fresh) {
            w.write("old_token,new_token");
            w.newLine();
            w.flush();
        }
        return w;
    }
}
