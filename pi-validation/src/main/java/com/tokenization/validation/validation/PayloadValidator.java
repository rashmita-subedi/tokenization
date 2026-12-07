package com.tokenization.validation.validation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tokenization.validation.config.ValidationProperties;
import com.tokenization.validation.web.ServerResponses.FieldError;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Finds the PI in a request (JSON body at any depth, and the query string), judges each value, and returns ALL the
 * errors, not just the first. It never changes the body.
 *
 * <p>How a value under a PI field name is judged:
 * <ul>
 *   <li>text: judged as-is (blank is skipped: "required" is central's job)</li>
 *   <li>number: judged as its digits, so {@code "customerNumber": 123} fails like {@code "123"} does</li>
 *   <li>array: every element is judged with the same rule</li>
 *   <li>object: its own fields are judged by their own names</li>
 *   <li>true/false: always invalid</li>
 *   <li>null: skipped</li>
 * </ul>
 *
 * <p>The bank code selects the mobile rule. It comes from the X-Bank-Code header, else the body's (or query's)
 * {@code bankCode}. When both are present they must agree, so a request cannot pick a looser rule than its own bank's.
 */
@Component
public class PayloadValidator {

    static final String BANK_CODE_FIELD = "bankCode";
    static final String BANK_CODE_MISMATCH = "Bank code does not match the X-Bank-Code header.";
    static final String INVALID_VALUE = "Invalid value";

    private final Map<String, PiType> piFields = new HashMap<>();   // keys lower-case
    private final PiValidator validator;

    public PayloadValidator(ValidationProperties props, PiValidator validator) {
        if (props.piFields() == null || props.piFields().isEmpty())
            throw new IllegalStateException("validation.pi-fields is empty: nothing would be validated");
        props.piFields().forEach((name, type) -> piFields.put(name.toLowerCase(Locale.ROOT), type));
        this.validator = validator;
    }

    /** Which PI type a field name is, or null when the field is not PI. Case-insensitive. */
    public PiType piTypeOf(String fieldName) {
        return piFields.get(fieldName.toLowerCase(Locale.ROOT));
    }

    /**
     * @param root           the parsed request body
     * @param bankCodeHeader value of the X-Bank-Code header, or null
     * @return the field errors, empty when the body is valid
     */
    public List<FieldError> validate(JsonNode root, String bankCodeHeader) {
        List<FieldError> errors = new ArrayList<>();
        JsonNode bodyBank = root == null ? null : root.get(BANK_CODE_FIELD);
        String bankCode = resolveBankCode(bankCodeHeader,
                bodyBank != null && bodyBank.isValueNode() && !bodyBank.isNull() ? bodyBank.asText() : null, errors);
        walk(root, "", null, bankCode, errors);
        return errors;
    }

    /**
     * Query string parameters, already URL-decoded. A parameter given several times is judged every time.
     * Field names in errors are the parameter names.
     */
    public List<FieldError> validateQuery(Map<String, List<String>> params, String bankCodeHeader) {
        List<FieldError> errors = new ArrayList<>();
        if (params.isEmpty()) return errors;
        List<String> queryBank = params.get(BANK_CODE_FIELD);
        String bankCode = resolveBankCode(bankCodeHeader,
                queryBank == null || queryBank.isEmpty() ? null : queryBank.get(0), errors);
        params.forEach((name, values) -> {
            PiType type = piTypeOf(name);
            if (type == null) return;
            for (String v : values) judgeText(type, v, name, bankCode, errors);
        });
        return errors;
    }

    private static String resolveBankCode(String header, String other, List<FieldError> errors) {
        boolean hasHeader = header != null && !header.isBlank();
        boolean hasOther = other != null && !other.isBlank();
        if (hasHeader && hasOther && !header.trim().equalsIgnoreCase(other.trim()))
            errors.add(new FieldError(BANK_CODE_FIELD, other, BANK_CODE_MISMATCH));
        return hasHeader ? header : hasOther ? other : null;
    }

    /**
     * Depth-first walk. The path is built as "applicants[0].mobileNumber" so the caller can find the exact field.
     * {@code type} is the PI type of the field this node sits under (null when it is not a PI field).
     */
    private void walk(JsonNode node, String path, PiType type, String bankCode, List<FieldError> errors) {
        if (node instanceof ObjectNode obj) {
            obj.properties().forEach(entry -> {
                String field = entry.getKey();
                String fieldPath = path.isEmpty() ? field : path + "." + field;
                walk(entry.getValue(), fieldPath, piTypeOf(field), bankCode, errors);
            });
        } else if (node instanceof ArrayNode arr) {
            for (int i = 0; i < arr.size(); i++) walk(arr.get(i), path + "[" + i + "]", type, bankCode, errors);
        } else if (type != null && node != null && !node.isNull()) {
            if (node.isTextual()) judgeText(type, node.asText(), path, bankCode, errors);
            else if (node.isIntegralNumber()) judgeText(type, node.bigIntegerValue().toString(), path, bankCode, errors);
            else if (node.isNumber()) judgeText(type, node.asText(), path, bankCode, errors);   // 9.8E9 fails the rules
            else errors.add(new FieldError(path, node.asText(), INVALID_VALUE));
        }
    }

    private void judgeText(PiType type, String raw, String path, String bankCode, List<FieldError> errors) {
        if (raw == null || raw.isBlank()) return;
        validator.validate(type, raw, bankCode).ifPresent(msg -> errors.add(new FieldError(path, raw, msg)));
    }
}
