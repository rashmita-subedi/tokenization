package com.tokenization.validation.validation;

import java.util.Locale;
import java.util.regex.Pattern;

/** Kinds of personal information that are validated, each with the message a caller sees when a value fails. */
public enum PiType {
    MOBILE("Please enter a valid mobile number."),
    ACCOUNT("Invalid account number"),
    EMAIL("Invalid Email"),
    NAME("Name should be less than 255 characters long"),
    TEXT("Value should be less than 255 characters long");

    /** A formatted mobile: digits, spaces and hyphens, optionally with a leading +. Anything else is left as-is (and fails). */
    private static final Pattern MOBILE_FORMAT = Pattern.compile("\\+?[0-9][0-9 \\-]*");

    private final String message;

    PiType(String message) {
        this.message = message;
    }

    public String message() {
        return message;
    }

    /**
     * Canonical form the rules are checked against.
     * MOBILE: "98 4556 7548", "+977 9845567548" and "977-9845567548" are judged as 9845567548. Letters or other symbols
     * are NOT stripped, so "98abc45567548" stays as it is and fails the rule.
     */
    public String normalize(String raw) {
        String v = raw.trim();
        return switch (this) {
            case MOBILE -> {
                if (!MOBILE_FORMAT.matcher(v).matches()) yield v;
                String digits = v.replaceAll("\\D", "");
                yield digits.length() == 13 && digits.startsWith("977") ? digits.substring(3) : digits;
            }
            case ACCOUNT -> v.toUpperCase(Locale.ROOT);
            case EMAIL -> v.toLowerCase(Locale.ROOT);
            case NAME, TEXT -> raw;   // length is judged on exactly what central receives
        };
    }
}
