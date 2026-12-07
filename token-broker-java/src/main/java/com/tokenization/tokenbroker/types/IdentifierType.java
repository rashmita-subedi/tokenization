package com.tokenization.tokenbroker.types;

import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * An identifier type the broker issues tokens for.
 * @param pattern   strict validation on the bank side; the WHOLE value must match, nothing is trimmed or fixed
 * @param message   field error message (never contains the value)
 * @param generator draws a random token in the type's token format
 */
public record IdentifierType(String name, Pattern pattern, String message, Supplier<String> generator) {

    public boolean accepts(String value) {
        return value != null && pattern.matcher(value).matches();
    }

    public String generate() {
        return generator.get();
    }
}
