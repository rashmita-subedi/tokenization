package com.tokenization.tokenbroker.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.oprf.MatchTokens;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.tokenization.tokenbroker.types.IdentifierType;
import com.tokenization.tokenbroker.types.IdentifierTypes;

import javax.net.ssl.SSLContext;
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

    /** JVM default TLS (no client certificate). Use the SSLContext constructor for mTLS. */
    public BrokerClient(String brokerUrl, String apiKey, IdentifierTypes types) {
        this(brokerUrl, apiKey, types, Tls.httpClient(null));
    }

    /**
     * With a TLS context, normally {@link Tls#mutual} so the broker sees this bank's certificate:
     * {@code new BrokerClient("https://broker:8095", key, types, Tls.mutual(bankP12, pw, brokerCaPem, null))}.
     */
    public BrokerClient(String brokerUrl, String apiKey, IdentifierTypes types, SSLContext ssl) {
        this(brokerUrl, apiKey, types, Tls.httpClient(ssl));
    }

    /**
     * @throws IllegalArgumentException for a plain http:// URL to another machine: the API key and tokens would cross the
     *         network unencrypted. http:// is accepted only for localhost (development and tests).
     */
    public BrokerClient(String brokerUrl, String apiKey, IdentifierTypes types, HttpClient http) {
        URI uri = URI.create(brokerUrl);
        if (!"https".equalsIgnoreCase(uri.getScheme()) && !("http".equalsIgnoreCase(uri.getScheme()) && Tls.isLoopback(uri))) {
            throw new IllegalArgumentException("Broker URL must be https:// (plain http:// is only allowed to localhost).");
        }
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
        } catch (javax.net.ssl.SSLHandshakeException e) {
            // certificate not trusted on either side: a configuration fault, retrying will not help
            throw new ApiException(502, "TLS handshake with the token broker failed.");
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
