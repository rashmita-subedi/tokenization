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
            obj.properties().forEach(entry -> {
                String field = entry.getKey();
                JsonNode value = entry.getValue();
                String fieldPath = path.isEmpty() ? field : path + "." + field;
                PiType type = props.piTypeOf(field);
                if (type != null && value.isTextual() && !value.asText().isBlank()) {
                    String raw = value.asText();
                    validator.validate(type, raw, bankCode).ifPresentOrElse(
                            msg -> errors.add(new ServerResponses.FieldError(fieldPath, raw, msg)),
                            () -> out.add(() -> obj.put(field, tokens.tokenize(type, raw))));
                } else {
                    collect(value, fieldPath, bankCode, errors, out);
                }
            });
        } else if (node instanceof ArrayNode arr) {
            for (int i = 0; i < arr.size(); i++) collect(arr.get(i), path + "[" + i + "]", bankCode, errors, out);
        }
    }

    /** Replaces any known token in the response (whole values, or embedded in text) with the real value. */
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
        } else if (node.isContainerNode()) {
            node.forEach(child -> gatherCandidates(child, out));
        }
    }

    private void replace(JsonNode node, Map<String, String> real) {
        if (node instanceof ObjectNode obj) {
            obj.properties().forEach(e -> {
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
