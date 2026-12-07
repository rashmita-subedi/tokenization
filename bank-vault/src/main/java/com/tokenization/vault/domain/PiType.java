package com.tokenization.vault.domain;

import java.security.SecureRandom;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Kinds of personal information the vault holds. Each type has its own AES key and HMAC key, and its own token shape.
 * Token shapes match the tokenization agent, so central's existing @Pattern checks keep passing and a token issued by
 * the broker (mobile) or by the agent can be stored here as-is.
 */
public enum PiType {
    MOBILE("^9[6-8][0-9]{8}$"),
    ACCOUNT("^TK[A-Z0-9]{14}$"),
    NAME("^TKN[A-Z]{10}$"),
    EMAIL("^tk[a-z0-9]{16}@token\\.invalid$"),
    TEXT("^TKT-[A-Z0-9]{16}$");

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String DIGITS = "0123456789";
    private static final String UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String UPPER_NUM = UPPER + DIGITS;
    private static final String LOWER_NUM = "abcdefghijklmnopqrstuvwxyz" + DIGITS;

    private final Pattern tokenPattern;

    PiType(String tokenRegex) {
        this.tokenPattern = Pattern.compile(tokenRegex);
    }

    public boolean isValidToken(String token) {
        return token != null && tokenPattern.matcher(token).matches();
    }

    /** A new random token. Random, never derived from the value. */
    public String generateToken() {
        return switch (this) {
            case MOBILE -> "9" + (char) ('6' + RANDOM.nextInt(3)) + random(DIGITS, 8);
            case ACCOUNT -> "TK" + random(UPPER_NUM, 14);
            case NAME -> "TKN" + random(UPPER, 10);
            case EMAIL -> "tk" + random(LOWER_NUM, 16) + "@token.invalid";
            case TEXT -> "TKT-" + random(UPPER_NUM, 16);
        };
    }

    /** Canonical form used for the HMAC match key, so "98 4556 7548" and "9845567548" are the same value. */
    public String normalize(String raw) {
        String v = raw.trim();
        return switch (this) {
            case MOBILE -> {
                String digits = v.replaceAll("\\D", "");
                yield digits.length() == 13 && digits.startsWith("977") ? digits.substring(3) : digits;
            }
            case ACCOUNT -> v.toUpperCase(Locale.ROOT);
            case EMAIL -> v.toLowerCase(Locale.ROOT);
            case NAME, TEXT -> v.replaceAll("\\s+", " ").toUpperCase(Locale.ROOT);
        };
    }

    private static String random(String alphabet, int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) sb.append(alphabet.charAt(RANDOM.nextInt(alphabet.length())));
        return sb.toString();
    }
}
