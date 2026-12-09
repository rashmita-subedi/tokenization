package com.tokenization.tokenagent.proxy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.tokenization.tokenagent.config.AgentProperties;
import com.tokenization.tokenagent.token.PiType;
import com.tokenization.tokenagent.token.TokenGenerator;
import com.tokenization.tokenagent.token.TokenizationService;
import com.tokenization.tokenagent.validation.PiValidator;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;

/** Walks JSON bodies: validate + tokenize PI fields on the way out, reveal tokens on the way back. */
@Component
public class PayloadTransformer {

    private final AgentProperties props;
    private final PiValidator validator;
    private final TokenizationService tokens;

    public PayloadTransformer(AgentProperties props, PiValidator validator, TokenizationService tokens) {
        this.props = props;
        this.validator = validator;
        this.tokens = tokens;
    }

    /** Validation errors (field path, rejected value, message). Empty means the body was tokenized in place. */
    public List<ServerResponses.FieldError> validateAndTokenize(JsonNode root, String bankCodeHeader) {
        String bankCode = bankCodeHeader != null ? bankCodeHeader
                : root != null && root.hasNonNull("bankCode") ? root.get("bankCode").asText() : null;

        List<ServerResponses.FieldError> errors = new ArrayList<>();
        List<Runnable> replacements = new ArrayList<>();
        collect(root, "", bankCode, errors, replacements);
        // Only touch the vault when the whole request is valid.
        if (errors.isEmpty()) replacements.forEach(Runnable::run);
        return errors;
    }

    private void collect(JsonNode node, String path, String bankCode, List<ServerResponses.FieldError> errors, List<Runnable> out) {
        if (node instanceof ObjectNode obj) {
            String gidField = props.broker().globalIdField();
            String callerGid = fieldNamed(obj, gidField);          // what the caller sent under the global-id name, if anything
            boolean[] hasSource = {false};
            obj.properties().forEach(entry -> {
                String field = entry.getKey();
                if (field.equals(callerGid)) return;                 // decided below: never taken from the caller
                String fieldPath = path.isEmpty() ? field : path + "." + field;
                PiType type = props.piTypeOf(field);
                java.util.function.Consumer<String> onGlobal = null;
                if (type != null && props.broker().isGlobalIdSource(field) && isScalar(entry.getValue())) {
                    hasSource[0] = true;
                    // the agent's own value replaces the caller's; with no global id (broker off) the field is dropped
                    onGlobal = gid -> {
                        if (callerGid != null) obj.remove(callerGid);
                        if (gid != null) obj.put(gidField, gid);
                    };
                }
                if (type != null) piValue(type, entry.getValue(), fieldPath, bankCode, errors, out, v -> obj.set(field, v), onGlobal);
                else collect(entry.getValue(), fieldPath, bankCode, errors, out);
            });
            if (callerGid != null && !hasSource[0]) {
                errors.add(new ServerResponses.FieldError(path.isEmpty() ? callerGid : path + "." + callerGid, null,
                        gidField + " is set by the tokenization agent, from the customerNumber in the same object"));
            }
        } else if (node instanceof ArrayNode arr) {
            for (int i = 0; i < arr.size(); i++) collect(arr.get(i), path + "[" + i + "]", bankCode, errors, out);
        }
    }

    private static boolean isScalar(JsonNode v) {
        return v != null && (v.isTextual() || v.isNumber()) && !v.asText().isBlank();
    }

    /** The object's own key equal to {@code name} ignoring case, or null. */
    private static String fieldNamed(ObjectNode obj, String name) {
        if (name == null || name.isBlank()) return null;
        for (java.util.Iterator<String> it = obj.fieldNames(); it.hasNext(); ) {
            String k = it.next();
            if (k.equalsIgnoreCase(name)) return k;
        }
        return null;
    }

    /**
     * A value under a PI field name. Nothing under a PI name may reach central untokenized:
     * text and numbers are validated and tokenized (a number becomes a text token), every element of an array is,
     * an object's own fields are judged by their own names, and true/false is invalid. null and blank are left alone.
     */
    private void piValue(PiType type, JsonNode value, String path, String bankCode, List<ServerResponses.FieldError> errors,
                         List<Runnable> out, java.util.function.Consumer<JsonNode> replace,
                         java.util.function.Consumer<String> onGlobal) {
        if (value == null || value.isNull()) return;
        if (value.isTextual() || value.isNumber()) {
            String raw = value.isIntegralNumber() ? value.bigIntegerValue().toString() : value.asText();
            if (raw.isBlank()) return;
            validator.validate(type, raw, bankCode).ifPresentOrElse(
                    msg -> errors.add(new ServerResponses.FieldError(path, raw, msg)),
                    () -> out.add(() -> {
                        TokenizationService.Tokenized t = tokens.tokenize(type, raw);
                        replace.accept(new TextNode(t.token()));
                        if (onGlobal != null) onGlobal.accept(t.globalId());
                    }));
        } else if (value instanceof ArrayNode arr) {
            for (int i = 0; i < arr.size(); i++) {
                int index = i;
                piValue(type, arr.get(i), path + "[" + i + "]", bankCode, errors, out, v -> arr.set(index, v), null);
            }
        } else if (value instanceof ObjectNode) {
            collect(value, path, bankCode, errors, out);
        } else {
            errors.add(new ServerResponses.FieldError(path, value.asText(), "Invalid value"));
        }
    }

    /** The query string with every PI parameter validated and tokenized, or the errors. Other parameters stay byte for byte. */
    public record QueryResult(String query, List<ServerResponses.FieldError> errors) { }

    /** @throws IllegalArgumentException when the query string has an invalid %-escape */
    public QueryResult validateAndTokenizeQuery(String rawQuery, String bankCodeHeader) {
        if (rawQuery == null || rawQuery.isEmpty()) return new QueryResult(rawQuery, List.of());
        String[] pairs = rawQuery.split("&", -1);
        String[] names = new String[pairs.length], values = new String[pairs.length];
        String bankCode = bankCodeHeader;
        for (int i = 0; i < pairs.length; i++) {
            int eq = pairs[i].indexOf('=');
            names[i] = java.net.URLDecoder.decode(eq < 0 ? pairs[i] : pairs[i].substring(0, eq), java.nio.charset.StandardCharsets.UTF_8);
            values[i] = eq < 0 ? "" : java.net.URLDecoder.decode(pairs[i].substring(eq + 1), java.nio.charset.StandardCharsets.UTF_8);
            if (bankCode == null && names[i].equals("bankCode")) bankCode = values[i];
        }
        List<ServerResponses.FieldError> errors = new ArrayList<>();
        List<Runnable> replacements = new ArrayList<>();
        for (int i = 0; i < pairs.length; i++) {
            PiType type = pairs[i].isEmpty() ? null : props.piTypeOf(names[i]);
            if (type == null || values[i].isBlank()) continue;
            int index = i;
            String raw = values[i];
            validator.validate(type, raw, bankCode).ifPresentOrElse(
                    msg -> errors.add(new ServerResponses.FieldError(names[index], raw, msg)),
                    () -> replacements.add(() -> pairs[index] = pairs[index].substring(0, pairs[index].indexOf('=') + 1)
                            + java.net.URLEncoder.encode(tokens.tokenize(type, raw).token(), java.nio.charset.StandardCharsets.UTF_8)));
        }
        if (!errors.isEmpty()) return new QueryResult(null, errors);
        replacements.forEach(Runnable::run);
        return new QueryResult(String.join("&", pairs), List.of());
    }

    /**
     * Replaces any known token in the response (whole values, or embedded in text) with the real value. The global
     * customer ID field is never touched: it is not a token of this bank, and an ID that happened to equal another
     * customer's bank token must not be revealed as that customer's number.
     */
    public void reveal(JsonNode root, String actor) {
        Set<String> candidates = new HashSet<>();
        gatherCandidates(root, candidates);
        if (candidates.isEmpty()) return;
        Map<String, String> real = tokens.revealAll(candidates, actor);
        if (!real.isEmpty()) replace(root, real);
    }

    private void gatherCandidates(JsonNode node, Set<String> out) {
        if (node == null) return;
        if (node.isTextual()) {
            String s = node.asText();
            if (TokenGenerator.MOBILE_TOKEN.matcher(s).matches()) out.add(s);
            Matcher m = TokenGenerator.EMBEDDED_TOKEN.matcher(s);
            while (m.find()) out.add(m.group(1));
        } else if (node instanceof ObjectNode obj) {
            obj.properties().forEach(e -> { if (!isGlobalIdField(e.getKey())) gatherCandidates(e.getValue(), out); });
        } else if (node.isContainerNode()) {
            node.forEach(child -> gatherCandidates(child, out));
        }
    }

    private boolean isGlobalIdField(String name) {
        String g = props.broker().globalIdField();
        return g != null && !g.isBlank() && g.equalsIgnoreCase(name);
    }

    private void replace(JsonNode node, Map<String, String> real) {
        if (node instanceof ObjectNode obj) {
            obj.properties().forEach(e -> {
                if (isGlobalIdField(e.getKey())) return;
                if (e.getValue().isTextual()) e.setValue(new TextNode(substitute(e.getValue().asText(), real)));
                else replace(e.getValue(), real);
            });
        } else if (node instanceof ArrayNode arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i).isTextual()) arr.set(i, new TextNode(substitute(arr.get(i).asText(), real)));
                else replace(arr.get(i), real);
            }
        }
    }

    private static String substitute(String s, Map<String, String> real) {
        if (real.containsKey(s)) return real.get(s);
        Matcher m = TokenGenerator.EMBEDDED_TOKEN.matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) m.appendReplacement(sb, Matcher.quoteReplacement(real.getOrDefault(m.group(1), m.group(1))));
        m.appendTail(sb);
        return sb.toString();
    }
}
