package com.tokenization.tokenbroker.oprf;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.regex.Pattern;

/** Shared helpers between the broker and the bank side (same rules as the Node broker's src/oprf.js). */
public final class MatchTokens {

    public static final Pattern MATCH_TOKEN = Pattern.compile("mt_[0-9a-f]{32}");

    private MatchTokens() { }

    /** Domain-separated OPRF input: the type is part of the input so a mobile can never collide with another type. */
    public static byte[] oprfInput(String type, String normalizedValue) {
        return (type + '\u001f' + normalizedValue).getBytes(StandardCharsets.UTF_8);
    }

    /** Match token = first 128 bits of the OPRF output. Same value + same broker key gives the same match token at every bank. */
    public static String fromOutput(byte[] output) {
        return "mt_" + HexFormat.of().formatHex(output, 0, 16);
    }

    public static boolean isValid(String matchToken) {
        return matchToken != null && MATCH_TOKEN.matcher(matchToken).matches();
    }
}
