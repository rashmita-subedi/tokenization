package com.tokenization.tokenbroker.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.oprf.MatchTokens;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.tokenization.tokenbroker.types.IdentifierType;
import com.tokenization.tokenbroker.types.IdentifierTypes;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Bank-side client: turns a real value into the global token using the blinded exchange with the broker.
 * The real value never leaves the bank: only a blinded curve point and a match token are sent.
 *
 * <p>No Spring dependency on purpose: the Java tokenization agent calls this class directly.
 */
public class BrokerClient {

    public record GlobalToken(String token, boolean created) { }

    private final String brokerUrl;
    private final String apiKey;
    private final IdentifierTypes types;
    private final HttpClient http;
    private final ObjectMapper mapper = new ObjectMapper();

    public BrokerClient(String brokerUrl, String apiKey, IdentifierTypes types) {
        this(brokerUrl, apiKey, types,
                HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5)).build());
    }

    public BrokerClient(String brokerUrl, String apiKey, IdentifierTypes types, HttpClient http) {
        this.brokerUrl = brokerUrl.replaceAll("/+$", "");
        this.apiKey = apiKey;
        this.types = types;
        this.http = http;
    }

    /** Validates (strictly, no silent fixing), blinds, evaluates at the broker, unblinds and asks for the global token. */
    public GlobalToken globalToken(String typeName, String value) {
        IdentifierType type = types.require(typeName);
        if (!type.accepts(value)) throw ApiException.invalid("value", type.message());   // the value is never echoed

        P256Oprf.Blinded blinded = P256Oprf.blind(MatchTokens.oprfInput(type.name(), value));
        Map<String, Object> evalBody = new LinkedHashMap<>();
        evalBody.put("type", type.name());
        evalBody.put("blinded", Base64.getEncoder().encodeToString(blinded.request()));
        JsonNode evaluated = post("/oprf/evaluate", evalBody);

        String matchToken;
        try {
            byte[] evaluation = Base64.getDecoder().decode(evaluated.path("evaluation").asText(""));
            matchToken = MatchTokens.fromOutput(P256Oprf.finalize(blinded, evaluation));
        } catch (IllegalArgumentException e) {
            throw new ApiException(502, "Token broker sent an invalid evaluation.");
        }

        Map<String, Object> issueBody = new LinkedHashMap<>();
        issueBody.put("type", type.name());
        issueBody.put("matchToken", matchToken);
        JsonNode issued = post("/token/issue", issueBody);
        if (!issued.path("token").isTextual()) throw new ApiException(502, "Token broker sent no token.");
        return new GlobalToken(issued.path("token").textValue(), issued.path("created").asBoolean());
    }

    private JsonNode post(String path, Map<String, Object> body) {
        HttpResponse<byte[]> res;
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(brokerUrl + path))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + apiKey)
                    .POST(HttpRequest.BodyPublishers.ofByteArray(mapper.writeValueAsBytes(body)))
                    .build();
            res = http.send(req, HttpResponse.BodyHandlers.ofByteArray());
        } catch (IOException e) {
            throw new ApiException(503, "Token broker is unreachable.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ApiException(503, "Token broker is unreachable.");
        }
        int s = res.statusCode();
        if (s < 200 || s >= 300) {
            // 429/503 from the broker: the caller should retry later. Anything else (400/401/409/5xx) is a configuration or
            // integration fault between this bank and the broker, reported as 502 so it is not mistaken for a customer input error.
            ApiException e = new ApiException(s == 429 || s == 503 ? s : 502, "Token broker answered " + s + ".");
            res.headers().firstValue("Retry-After").ifPresent(v -> e.withHeader("Retry-After", v));
            throw e;
        }
        try {
            return mapper.readTree(res.body());
        } catch (IOException e) {
            throw new ApiException(502, "Token broker sent an unreadable answer.");
        }
    }
}
