package com.tokenization.tokenbroker.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.oprf.MatchTokens;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.tokenization.tokenbroker.oprf.ThresholdOprf;
import com.tokenization.tokenbroker.types.IdentifierType;
import com.tokenization.tokenbroker.types.IdentifierTypes;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Bank-side client: turns a real value into the global customer ID using the blinded exchange with the broker.
 * The real value never leaves the bank: only a blinded curve point and a match token are sent.
 *
 * <p>Two set-ups, same result for the same key:
 * <ul>
 *   <li><b>single</b>: one broker holds the whole OPRF key ({@code /oprf/evaluate}) and the registry ({@code /token/issue}).</li>
 *   <li><b>threshold</b> ({@link #threshold}): the key is split among the banks' share services listed in a
 *       {@link ShareDirectory}. The client sends the same blinded point to all of them in parallel, checks each answer's
 *       proof against the published public share, combines the first t valid answers into k·B, and asks the registry
 *       (which holds no key) for the global customer ID. Fewer than t valid answers: 503, nothing is issued.</li>
 * </ul>
 *
 * <p>No Spring dependency on purpose: the Java tokenization agent calls this class directly.
 */
public class BrokerClient {

    public record GlobalToken(String token, boolean created) { }

    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final String brokerUrl;
    private final String apiKey;
    private final IdentifierTypes types;
    private final HttpClient http;
    private final ObjectMapper mapper = new ObjectMapper();
    private final ShareDirectory shares;                 // null: single broker
    private final Map<String, String> shareApiKeys;      // bank code (upper case) -> this bank's API key at that share service
    private volatile Consumer<String> warnings = w -> { };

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
        this(brokerUrl, apiKey, types, http, null, Map.of());
    }

    private BrokerClient(String brokerUrl, String apiKey, IdentifierTypes types, HttpClient http, ShareDirectory shares,
                         Map<String, String> shareApiKeys) {
        URI uri = URI.create(brokerUrl);
        if (!"https".equalsIgnoreCase(uri.getScheme()) && !("http".equalsIgnoreCase(uri.getScheme()) && Tls.isLoopback(uri))) {
            throw new IllegalArgumentException("Broker URL must be https:// (plain http:// is only allowed to localhost).");
        }
        this.brokerUrl = brokerUrl.replaceAll("/+$", "");
        this.apiKey = apiKey;
        this.types = types;
        this.http = http;
        this.shares = shares;
        this.shareApiKeys = shareApiKeys;
    }

    /**
     * Threshold set-up: OPRF evaluation by the banks' share services in {@code shares}, tokens from the registry at
     * {@code registryUrl}. {@code shareApiKeys} maps each member bank's code to this bank's API key at that share service;
     * members without a key are not called.
     * @throws IllegalArgumentException when fewer than the threshold of members have a key (no token could ever be made)
     */
    public static BrokerClient threshold(String registryUrl, String registryApiKey, IdentifierTypes types, ShareDirectory shares,
                                         Map<String, String> shareApiKeys, HttpClient http) {
        Map<String, String> keys = new LinkedHashMap<>();
        shareApiKeys.forEach((bank, key) -> {
            if (key != null && !key.isBlank()) keys.put(bank.toUpperCase(Locale.ROOT), key);
        });
        long usable = shares.members().stream().filter(m -> keys.containsKey(m.bank().toUpperCase(Locale.ROOT))).count();
        if (usable < shares.threshold()) {
            throw new IllegalArgumentException("API keys for only " + usable + " of the share services, but " + shares.threshold()
                    + " are needed (members: " + String.join(", ", shares.members().stream().map(ShareDirectory.Member::bank).toList()) + ")");
        }
        return new BrokerClient(registryUrl, registryApiKey, types, http, shares, Map.copyOf(keys));
    }

    public static BrokerClient threshold(String registryUrl, String registryApiKey, IdentifierTypes types, ShareDirectory shares,
                                         Map<String, String> shareApiKeys, SSLContext ssl) {
        return threshold(registryUrl, registryApiKey, types, shares, shareApiKeys, Tls.httpClient(ssl));
    }

    /** Receives one line per share service that failed while a token was still made (for monitoring). */
    public void onWarning(Consumer<String> listener) {
        this.warnings = listener == null ? w -> { } : listener;
    }

    public boolean isThreshold() {
        return shares != null;
    }

    /** Validates (strictly, no silent fixing), blinds, evaluates at the broker, unblinds and asks for the global customer ID. */
    public GlobalToken globalToken(String typeName, String value) {
        IdentifierType type = types.require(typeName);
        if (!type.accepts(value)) throw ApiException.invalid("value", type.message());   // the value is never echoed

        P256Oprf.Blinded blinded = P256Oprf.blind(MatchTokens.oprfInput(type.name(), value));
        byte[] evaluation = shares == null ? singleEvaluation(type, blinded) : thresholdEvaluation(type, blinded);

        String matchToken;
        try {
            matchToken = MatchTokens.fromOutput(P256Oprf.finalize(blinded, evaluation));
        } catch (IllegalArgumentException e) {
            throw new ApiException(502, "Token broker sent an invalid evaluation.");
        }

        Map<String, Object> issueBody = new LinkedHashMap<>();
        issueBody.put("type", type.name());
        issueBody.put("matchToken", matchToken);
        JsonNode issued = post(brokerUrl, apiKey, "/token/issue", issueBody);
        if (!issued.path("token").isTextual()) throw new ApiException(502, "Token broker sent no token.");
        return new GlobalToken(issued.path("token").textValue(), issued.path("created").asBoolean());
    }

    private byte[] singleEvaluation(IdentifierType type, P256Oprf.Blinded blinded) {
        JsonNode evaluated = post(brokerUrl, apiKey, "/oprf/evaluate", evaluateBody(type, blinded));
        try {
            return Base64.getDecoder().decode(evaluated.path("evaluation").asText(""));
        } catch (IllegalArgumentException e) {
            throw new ApiException(502, "Token broker sent an invalid evaluation.");
        }
    }

    private record Answer(ShareDirectory.Member member, HttpResponse<byte[]> response, Throwable error) { }

    private byte[] thresholdEvaluation(IdentifierType type, P256Oprf.Blinded blinded) {
        byte[] body;
        try {
            body = mapper.writeValueAsBytes(evaluateBody(type, blinded));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        List<ShareDirectory.Member> callable = shares.members().stream()
                .filter(m -> shareApiKeys.containsKey(m.bank().toUpperCase(Locale.ROOT))).toList();
        BlockingQueue<Answer> answers = new LinkedBlockingQueue<>();
        List<CompletableFuture<HttpResponse<byte[]>>> pending = new ArrayList<>();
        for (ShareDirectory.Member m : callable) {
            HttpRequest req = HttpRequest.newBuilder(URI.create(m.url().replaceAll("/+$", "") + "/oprf/evaluate"))
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + shareApiKeys.get(m.bank().toUpperCase(Locale.ROOT)))
                    .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                    .build();
            CompletableFuture<HttpResponse<byte[]>> f = http.sendAsync(req, HttpResponse.BodyHandlers.ofByteArray());
            f.whenComplete((res, err) -> answers.add(new Answer(m, res, err)));
            pending.add(f);
        }

        Map<Integer, byte[]> valid = new TreeMap<>();
        List<String> problems = new ArrayList<>();
        boolean unavailable = false;
        long deadline = System.nanoTime() + TIMEOUT.plusSeconds(1).toNanos();
        try {
            for (int received = 0; received < callable.size() && valid.size() < shares.threshold(); received++) {
                Answer a = answers.poll(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                if (a == null) {
                    problems.add("no answer in time from the remaining share services");
                    unavailable = true;
                    break;
                }
                String problem = check(a, blinded, valid);
                if (problem != null) {
                    problems.add(a.member().bank() + ": " + problem);
                    if (problem.startsWith("unreachable") || problem.startsWith("busy")) unavailable = true;
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ApiException(503, "Token broker share services are unreachable.");
        } finally {
            pending.forEach(f -> f.cancel(true));    // answers after the first t valid ones are not needed
        }

        int t = shares.threshold();
        if (valid.size() < t) {
            throw new ApiException(unavailable ? 503 : 502, "Token broker shares: " + valid.size() + " of the " + t
                    + " needed answered validly (" + String.join("; ", problems) + ").");
        }
        problems.forEach(p -> warnings.accept("Token broker share service " + p));
        return ThresholdOprf.combine(valid);
    }

    /** Adds a valid partial to {@code valid}, or returns why the answer is not usable. */
    private String check(Answer a, P256Oprf.Blinded blinded, Map<Integer, byte[]> valid) {
        if (a.error() != null) {
            Throwable cause = a.error() instanceof CompletionException && a.error().getCause() != null ? a.error().getCause() : a.error();
            return cause instanceof SSLHandshakeException ? "TLS handshake failed" : "unreachable";
        }
        int s = a.response().statusCode();
        if (s == 429 || s == 503) return "busy (answered " + s + ")";
        if (s < 200 || s >= 300) return "answered " + s;
        JsonNode j;
        byte[] evaluation;
        byte[] proof;
        try {
            j = mapper.readTree(a.response().body());
            evaluation = Base64.getDecoder().decode(j.path("evaluation").asText(""));
            proof = Base64.getDecoder().decode(j.path("proof").asText(""));
        } catch (IOException | IllegalArgumentException e) {
            return "unreadable answer";
        }
        int index = j.path("index").asInt(-1);
        if (index != a.member().index()) return "answered as share " + index + ", but it is share " + a.member().index() + " in the directory";
        if (!ThresholdOprf.verify(a.member().publicShare(), blinded.request(), evaluation, proof)) {
            return "invalid proof (its answer was not made with its published key share)";
        }
        valid.put(index, evaluation);
        return null;
    }

    private static Map<String, Object> evaluateBody(IdentifierType type, P256Oprf.Blinded blinded) {
        Map<String, Object> evalBody = new LinkedHashMap<>();
        evalBody.put("type", type.name());
        evalBody.put("blinded", Base64.getEncoder().encodeToString(blinded.request()));
        return evalBody;
    }

    private JsonNode post(String baseUrl, String key, String path, Map<String, Object> body) {
        HttpResponse<byte[]> res;
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + path))
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + key)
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
