package com.tokenization.tokenbroker.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.tokenization.tokenbroker.error.ApiException;
import jakarta.servlet.http.HttpServletRequest;

import java.io.IOException;
import java.io.InputStream;

/**
 * Reads request bodies by hand (not with @RequestBody) so the order of checks is exact: route, then authentication,
 * then size, then JSON syntax, then fields. A bounded read also means a huge body is never buffered.
 */
public final class JsonBodies {

    private JsonBodies() { }

    public static JsonNode read(HttpServletRequest request, int maxBytes, ObjectMapper mapper) {
        byte[] bytes;
        try (InputStream in = request.getInputStream()) {
            bytes = in.readNBytes(maxBytes + 1);
        } catch (IOException e) {
            throw new ApiException(400, "Malformed JSON request");
        }
        if (bytes.length > maxBytes) throw new ApiException(413, "Request body too large.");
        if (bytes.length == 0) return JsonNodeFactory.instance.objectNode();
        try {
            JsonNode node = mapper.readTree(bytes);
            return node == null || node.isMissingNode() ? JsonNodeFactory.instance.objectNode() : node;
        } catch (IOException e) {
            throw new ApiException(400, "Malformed JSON request");
        }
    }

    /** The field's value when it is a JSON string, else null. */
    public static String text(JsonNode body, String field) {
        JsonNode n = body.get(field);
        return n != null && n.isTextual() ? n.textValue() : null;
    }
}
