package com.tokenization.tokenagent.token;

import java.util.Locale;

/** Kinds of personal information the agent tokenizes. Each type has its own AES key and HMAC match key. */
public enum PiType {
    MOBILE, ACCOUNT, NAME, EMAIL, TEXT;

    /** Canonical form used for the HMAC match key, so "98 4556 7548" and "9845567548" match. */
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
}
