package com.tokenization.tokenagent.ops;

import com.tokenization.tokenagent.TokenizationAgentApplication;
import com.tokenization.tokenagent.token.PiType;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * {@code java -jar tokenization-agent.jar backfill --out=mapping.csv [--type=MOBILE] [--dry-run] [spring options]}
 *
 * <p>Uses the agent's normal configuration (VAULT_*, BROKER_*), plus VAULT_ADMIN_API_KEY in remote mode.
 * Exit code 0 when every value has its global customer ID, 1 on a conflict or an error (safe to re-run), 2 for usage errors.
 */
public final class BackfillCommand {

    private BackfillCommand() { }

    public static int run(String[] args) {
        Path out = null;
        PiType type = PiType.MOBILE;
        boolean dryRun = false;
        List<String> springArgs = new ArrayList<>();
        try {
            for (String a : args) {
                if (a.startsWith("--out=")) out = Path.of(a.substring(6));
                else if (a.startsWith("--type=")) type = PiType.valueOf(a.substring(7).toUpperCase(Locale.ROOT));
                else if (a.equals("--dry-run")) dryRun = true;
                else springArgs.add(a);
            }
        } catch (IllegalArgumentException e) {
            System.err.println("Unknown --type. Use one of MOBILE, ACCOUNT, NAME, EMAIL, TEXT.");
            return 2;
        }
        if (out == null && !dryRun) {
            System.err.println("Usage: backfill --out=mapping.csv [--type=MOBILE] [--dry-run]");
            return 2;
        }
        springArgs.add("--spring.main.banner-mode=off");
        try (ConfigurableApplicationContext ctx = new SpringApplicationBuilder(TokenizationAgentApplication.class)
                .web(WebApplicationType.NONE).run(springArgs.toArray(String[]::new))) {
            System.out.println((dryRun ? "Dry run: counting " : "Assigning global customer IDs to ") + type + " values stored without one");
            Backfill.Summary s = ctx.getBean(Backfill.class).run(type, out, dryRun, System.out);
            System.out.println();
            System.out.println("Scanned:                 " + s.scanned());
            System.out.println("Already had one:         " + s.alreadyGlobal());
            if (dryRun) System.out.println("Would assign:            " + s.wouldAssign());
            else System.out.println("Assigned:                " + s.assigned() + "  (appended to " + out.toAbsolutePath() + ")");
            if (s.gone() > 0) System.out.println("Erased while running:    " + s.gone());
            if (!s.complete()) {
                System.out.println("Conflicts:               " + s.conflicts().size() + "  (global ID held by another value at this bank: investigate " + s.conflicts() + ")");
                return 1;
            }
            if (!dryRun) System.out.println("Done. Central sets globalCustomerId = global_customer_id WHERE customerNumber = bank_token, for each line.");
            return 0;
        } catch (RuntimeException e) {
            System.err.println("Backfill stopped: " + e.getMessage());
            System.err.println("It is safe to run it again; IDs already assigned are in the mapping file and the vault audit.");
            return 1;
        }
    }
}
