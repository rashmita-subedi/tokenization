package com.tokenization.tokenagent.token;

import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.util.regex.Pattern;

/**
 * Random (not derived) tokens. Formats are chosen so the UNCHANGED central service's own
 * validation still passes:
 * <ul>
 *   <li>MOBILE  -> 10 digits matching ^9[6-8]\d{8}$ (central @Pattern on customerNumber)</li>
 *   <li>ACCOUNT -> TK + 14 [A-Z0-9]  (fits ^[a-zA-Z0-9-]*$, max 30)</li>
 *   <li>NAME    -> TKN + 10 [A-Z]    (letters only, 2..50 chars)</li>
 *   <li>EMAIL   -> tk + 16 [a-z0-9] @token.invalid</li>
 *   <li>TEXT    -> TKT- + 16 [A-Z0-9]</li>
 * </ul>
 */
@Component
public class TokenGenerator {

    private static final String DIGITS = "0123456789";
    private static final String UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String UPPER_NUM = UPPER + DIGITS;
    private static final String LOWER_NUM = "abcdefghijklmnopqrstuvwxyz" + DIGITS;

    /** Tokens that can be found embedded inside longer strings (mobile tokens only match as a whole value). */
    public static final Pattern EMBEDDED_TOKEN = Pattern.compile(
            "\\b(TKN[A-Z]{10}|TK[A-Z0-9]{14}|TKT-[A-Z0-9]{16}|tk[a-z0-9]{16}@token\\.invalid)\\b");
    public static final Pattern MOBILE_TOKEN = Pattern.compile("^9[6-8][0-9]{8}$");

    private final SecureRandom random = new SecureRandom();

    public String generate(PiType type) {
        return switch (type) {
            case MOBILE -> "9" + (char) ('6' + random.nextInt(3)) + randomString(DIGITS, 8);
            case ACCOUNT -> "TK" + randomString(UPPER_NUM, 14);
            case NAME -> "TKN" + randomString(UPPER, 10);
            case EMAIL -> "tk" + randomString(LOWER_NUM, 16) + "@token.invalid";
            case TEXT -> "TKT-" + randomString(UPPER_NUM, 16);
        };
    }

    private String randomString(String alphabet, int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) sb.append(alphabet.charAt(random.nextInt(alphabet.length())));
        return sb.toString();
    }
}
