package com.tokenization.tokenbroker.tools;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tokenization.tokenbroker.broker.BankDirectory;
import com.tokenization.tokenbroker.client.Tls;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * {@code add-bank SCB [ratePerMinute] [dailyIssueCap] [--cert=<bank-client-cert.pem>]}: creates an API key for a bank.
 * The key is printed ONCE; only its SHA-256 is stored in config/banks.json (or BANKS_FILE). With --cert the bank's mTLS
 * client certificate is pinned (certSha256), which production mode requires. Running it again for a code replaces the
 * key, limits and pin; the broker reads banks.json at start-up, so restart it afterwards.
 */
public final class AddBankCommand {

    private static final Pattern CODE = Pattern.compile("[A-Z0-9_]{2,20}");
    private static final String USAGE = "Usage: java -jar token-broker.jar add-bank <BANKCODE> [ratePerMinute] [dailyIssueCap] [--cert=<bank-cert.pem>]";

    private AddBankCommand() { }

    public static int run(String[] args, Map<String, String> env) {
        List<String> positional = new ArrayList<>();
        String certFile = null;
        for (int i = 0; i < args.length; i++) {
            if (args[i].startsWith("--cert=")) certFile = args[i].substring("--cert=".length());
            else if (args[i].equals("--cert") && i + 1 < args.length) certFile = args[++i];
            else if (args[i].startsWith("--")) {
                System.err.println("Unknown option " + args[i] + "\n" + USAGE);
                return 1;
            } else positional.add(args[i]);
        }
        if (positional.isEmpty() || positional.size() > 3 || !CODE.matcher(positional.get(0)).matches()) {
            System.err.println(USAGE);
            return 1;
        }
        String code = positional.get(0);
        Path file = Path.of(env.getOrDefault("BANKS_FILE", "config/banks.json"));
        ObjectMapper json = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
        try {
            String certSha256 = certFile == null ? null : Tls.certSha256(Tls.readCertificate(Path.of(certFile)));
            int rate = positional.size() > 1 ? Integer.parseInt(positional.get(1)) : 60;
            long cap = positional.size() > 2 ? Long.parseLong(positional.get(2)) : 100_000;
            if (rate < 1 || cap < 1) throw new NumberFormatException("ratePerMinute and dailyIssueCap must be positive");

            ObjectNode banks = Files.exists(file) ? (ObjectNode) json.readTree(file.toFile()) : json.createObjectNode();
            byte[] raw = new byte[32];
            new SecureRandom().nextBytes(raw);
            String apiKey = "tbk_" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
            ObjectNode bank = banks.putObject(code);
            bank.put("keySha256", HexFormat.of().formatHex(BankDirectory.sha256(apiKey)));
            bank.put("ratePerMinute", rate);
            bank.put("dailyIssueCap", cap);
            if (certSha256 != null) bank.put("certSha256", certSha256);
            if (file.toAbsolutePath().getParent() != null) Files.createDirectories(file.toAbsolutePath().getParent());
            json.writeValue(file.toFile(), banks);
            System.out.println("Bank " + code + " saved in " + file + " (hash only)"
                    + (certSha256 != null ? ", client certificate pinned: " + certSha256 : ", no client certificate pinned") + ".");
            System.out.println("API key for " + code + " (shown once, give it to the bank over a secure channel): " + apiKey);
            System.out.println("Restart the broker to load the change.");
            return 0;
        } catch (IOException | UncheckedIOException | NumberFormatException | IllegalStateException e) {
            System.err.println("Cannot add bank: " + e.getMessage());
            return 1;
        }
    }
}
