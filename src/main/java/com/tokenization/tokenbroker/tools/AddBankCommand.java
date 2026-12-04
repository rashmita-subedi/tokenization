package com.tokenization.tokenbroker.tools;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tokenization.tokenbroker.broker.BankDirectory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * {@code add-bank SCB [ratePerMinute] [dailyIssueCap]}: creates an API key for a bank. The key is printed ONCE;
 * only its SHA-256 is stored in config/banks.json (or BANKS_FILE).
 */
public final class AddBankCommand {

    private static final Pattern CODE = Pattern.compile("[A-Z0-9_]{2,20}");

    private AddBankCommand() { }

    public static int run(String[] args, Map<String, String> env) {
        if (args.length < 1 || !CODE.matcher(args[0]).matches()) {
            System.err.println("Usage: java -jar token-broker.jar add-bank <BANKCODE> [ratePerMinute] [dailyIssueCap]");
            return 1;
        }
        String code = args[0];
        Path file = Path.of(env.getOrDefault("BANKS_FILE", "config/banks.json"));
        ObjectMapper json = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
        try {
            ObjectNode banks = Files.exists(file) ? (ObjectNode) json.readTree(file.toFile()) : json.createObjectNode();
            byte[] raw = new byte[32];
            new SecureRandom().nextBytes(raw);
            String apiKey = "tbk_" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
            ObjectNode bank = banks.putObject(code);
            bank.put("keySha256", HexFormat.of().formatHex(BankDirectory.sha256(apiKey)));
            bank.put("ratePerMinute", args.length > 1 ? Integer.parseInt(args[1]) : 60);
            bank.put("dailyIssueCap", args.length > 2 ? Long.parseLong(args[2]) : 100_000);
            if (file.toAbsolutePath().getParent() != null) Files.createDirectories(file.toAbsolutePath().getParent());
            json.writeValue(file.toFile(), banks);
            System.out.println("Bank " + code + " saved in " + file + " (hash only).");
            System.out.println("API key for " + code + " (shown once, give it to the bank over a secure channel): " + apiKey);
            return 0;
        } catch (IOException | NumberFormatException e) {
            System.err.println("Cannot add bank: " + e.getMessage());
            return 1;
        }
    }
}
