package com.tokenization.tokenbroker.types;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.error.ApiException;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Identifier types loaded from config/types.json (same file format as the Node broker).
 * To add a type (for example a national ID), add an entry: a validation pattern for the bank side and a tokenFormat
 * ("mobile" keeps the 9[6-8]xxxxxxxx shape central's @Pattern expects; "opaque" is TK + 16 characters).
 */
public final class IdentifierTypes {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final Map<String, Supplier<String>> FORMATS = Map.of(
            "mobile", () -> "9" + (6 + RANDOM.nextInt(3)) + String.format("%08d", RANDOM.nextInt(100_000_000)),
            "opaque", () -> {
                StringBuilder sb = new StringBuilder("TK");
                for (int i = 0; i < 16; i++) sb.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
                return sb.toString();
            });

    private final Map<String, IdentifierType> types;

    public IdentifierTypes(Map<String, IdentifierType> types) {
        this.types = Collections.unmodifiableMap(new LinkedHashMap<>(types));
    }

    /** Loads from a file, or from the bundled config/types.json when the path is blank. */
    public static IdentifierTypes load(String file) {
        try (InputStream in = file == null || file.isBlank()
                ? IdentifierTypes.class.getResourceAsStream("/config/types.json")
                : Files.newInputStream(Path.of(file))) {
            if (in == null) throw new IllegalStateException("config/types.json not found on the classpath");
            return parse(new ObjectMapper().readTree(in));
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read identifier types: " + e.getMessage(), e);
        }
    }

    static IdentifierTypes parse(JsonNode root) {
        Map<String, IdentifierType> out = new LinkedHashMap<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = root.fields(); it.hasNext(); ) {
            var e = it.next();
            String format = e.getValue().path("tokenFormat").asText();
            Supplier<String> gen = FORMATS.get(format);
            if (gen == null) throw new IllegalStateException("Type " + e.getKey() + ": unknown tokenFormat \"" + format + "\"");
            out.put(e.getKey(), new IdentifierType(e.getKey(),
                    Pattern.compile(e.getValue().path("pattern").asText()),
                    e.getValue().path("message").asText("Invalid value."), gen));
        }
        return new IdentifierTypes(out);
    }

    /** The type with this name, or a 400 naming the field "type". */
    public IdentifierType require(String name) {
        IdentifierType t = name == null ? null : types.get(name);
        if (t == null) throw ApiException.invalid("type", "type must be one of " + String.join(", ", types.keySet()));
        return t;
    }

    public Map<String, IdentifierType> all() {
        return types;
    }
}
