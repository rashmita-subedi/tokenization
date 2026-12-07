package com.tokenization.validation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Ways a request could get invalid PI past the proxy and into central. Every test here asserts that central
 * is NOT called, or that it receives exactly what the client sent.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class BypassTest {

    static final HttpServer CENTRAL;
    static final AtomicInteger CALLS = new AtomicInteger();
    static final AtomicReference<String> RECEIVED_QUERY = new AtomicReference<>();

    static {
        try {
            CENTRAL = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            CENTRAL.createContext("/", exchange -> {
                CALLS.incrementAndGet();
                RECEIVED_QUERY.set(exchange.getRequestURI().getRawQuery());
                exchange.getRequestBody().readAllBytes();
                if (exchange.getRequestURI().getPath().startsWith("/v4/redirect")) {
                    exchange.getResponseHeaders().add("Location", "http://elsewhere.invalid/v4/pay");
                    exchange.sendResponseHeaders(307, -1);
                    exchange.close();
                    return;
                }
                byte[] resp = "{\"statusCode\":200,\"message\":\"ok\"}".getBytes();
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, resp.length);
                exchange.getResponseBody().write(resp);
                exchange.close();
            });
            CENTRAL.start();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("central.base-url", () -> "http://127.0.0.1:" + CENTRAL.getAddress().getPort());
        r.add("validation.mobile-regex-by-bank.STRICTBANK", () -> "^98[0-9]{8}$");
        r.add("validation.max-body-size", () -> "1KB");
        r.add("validation.non-json-paths[0]", () -> "/v4/documents/**");
    }

    @AfterAll
    static void stop() {
        CENTRAL.stop(0);
    }

    @Autowired TestRestTemplate http;
    @Autowired ObjectMapper mapper;

    @BeforeEach
    void reset() {
        CALLS.set(0);
        RECEIVED_QUERY.set(null);
    }

    private ResponseEntity<String> post(String body, String contentType, HttpHeaders extra) {
        HttpHeaders h = new HttpHeaders();
        if (contentType != null) h.set(HttpHeaders.CONTENT_TYPE, contentType);
        if (extra != null) h.addAll(extra);
        return http.exchange("/v4/customer/registration", HttpMethod.POST, new HttpEntity<>(body, h), String.class);
    }

    private ResponseEntity<String> post(String body) {
        return post(body, "application/json", null);
    }

    private void assertRejected(ResponseEntity<String> res, int status) {
        assertThat(res.getStatusCode().value()).isEqualTo(status);
        assertThat(CALLS.get()).as("central must not be called").isZero();
    }

    @Test
    void piSentAsJsonNumberIsValidated() {
        assertRejected(post("{\"customerNumber\":9545567548}"), 400);
        assertRejected(post("{\"customerNumber\":123}"), 400);
        assertRejected(post("{\"customerNumber\":9.845567548E9}"), 400);
    }

    @Test
    void piSentAsJsonNumberThatIsValidIsForwarded() {
        assertThat(post("{\"customerNumber\":9845567548}").getStatusCode().value()).isEqualTo(200);
        assertThat(CALLS.get()).isEqualTo(1);
    }

    @Test
    void piSentAsBooleanOrInsideAnArrayIsJudged() {
        assertRejected(post("{\"customerNumber\":true}"), 400);
        assertRejected(post("{\"customerNumber\":[\"123\"]}"), 400);
        assertRejected(post("{\"customerNumber\":[\"9845567548\", 123]}"), 400);
    }

    @Test
    void trailingContentAfterTheJsonIsRefused() {
        // A lenient reader stops after the first value and would never see the second one.
        assertRejected(post("{\"remarks\":\"x\"} {\"customerNumber\":\"123\"}"), 400);
    }

    @Test
    void jsonBodyWithNonJsonContentTypeIsRefused() {
        assertRejected(post("{\"customerNumber\":\"123\"}", "text/plain", null), 415);
        assertRejected(post("customerNumber=123", "application/x-www-form-urlencoded", null), 415);
        assertRejected(post("{\"customerNumber\":\"123\"}", null, null), 415);
    }

    @Test
    void vendorJsonContentTypeIsValidatedToo() {
        assertRejected(post("{\"customerNumber\":\"123\"}", "application/vnd.tokenization+json", null), 400);
    }

    @Test
    void duplicateKeysAreRefused() {
        // Without this, one parser could read the first value and another the last.
        assertRejected(post("{\"customerNumber\":\"123\",\"customerNumber\":\"9845567548\"}"), 400);
        assertRejected(post("{\"customerNumber\":\"9845567548\",\"customerNumber\":\"123\"}"), 400);
    }

    @Test
    void mobileWithLettersOrJunkIsRejected() {
        assertRejected(post("{\"customerNumber\":\"98abc45567548\"}"), 400);
        assertRejected(post("{\"customerNumber\":\"9845567548;x\"}"), 400);
    }

    @Test
    void headerAndBodyBankCodeMustAgree() {
        HttpHeaders h = new HttpHeaders();
        h.add("X-Bank-Code", "OTHER");
        // 9612345678 is fine under the default rule but not under STRICTBANK.
        assertRejected(post("{\"bankCode\":\"STRICTBANK\",\"customerNumber\":\"9612345678\"}", "application/json", h), 400);
    }

    @Test
    void bankRuleAppliesWhateverTheCaseOfTheBankCode() {
        assertRejected(post("{\"bankCode\":\"strictbank\",\"customerNumber\":\"9612345678\"}"), 400);
    }

    @Test
    void piInQueryStringIsValidated() {
        ResponseEntity<String> res = http.getForEntity("/v4/customer?customerNumber=123", String.class);
        assertRejected(res, 400);
    }

    @Test
    void queryStringReachesCentralExactlyAsSent() {
        ResponseEntity<String> res = http.getForEntity(URI.create(
                http.getRootUri() + "/v4/customer?customerNumber=9845567548&note=a%2Bb%20c"), String.class);
        assertThat(res.getStatusCode().value()).isEqualTo(200);
        assertThat(RECEIVED_QUERY.get()).isEqualTo("customerNumber=9845567548&note=a%2Bb%20c");
    }

    @Test
    void oversizedBodyIsRefused() {
        assertRejected(post("{\"remarks\":\"" + "x".repeat(2000) + "\"}"), 413);
    }

    @Test
    void rejectedValueIsNotEchoedByDefault() throws Exception {
        JsonNode body = mapper.readTree(post("{\"customerNumber\":\"1234\"}").getBody());
        assertThat(body.at("/error/apiErrors/0").has("rejectedValue")).isFalse();
        assertThat(body.toString()).doesNotContain("1234");
    }

    @Test
    void validateEndpointIsOffByDefault() {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> res = http.postForEntity("/validate", new HttpEntity<>("{}", h), String.class);
        assertThat(res.getStatusCode().value()).isEqualTo(404);
    }

    @Test
    void redirectFromCentralIsPassedBackNotFollowed() throws Exception {
        // A raw client that does not follow redirects itself, so we see exactly what the proxy answered.
        java.net.http.HttpResponse<String> res = java.net.http.HttpClient.newBuilder()
                .followRedirects(java.net.http.HttpClient.Redirect.NEVER).build()
                .send(java.net.http.HttpRequest.newBuilder(URI.create(http.getRootUri() + "/v4/redirect"))
                                .header("Content-Type", "application/json")
                                .POST(java.net.http.HttpRequest.BodyPublishers.ofString("{\"customerNumber\":\"9845567548\"}")).build(),
                        java.net.http.HttpResponse.BodyHandlers.ofString());
        assertThat(res.statusCode()).isEqualTo(307);
        assertThat(res.headers().firstValue("Location")).hasValue("http://elsewhere.invalid/v4/pay");
        assertThat(CALLS.get()).as("sent to central once, not replayed elsewhere").isEqualTo(1);
    }

    @Test
    void onlyVersionedPathsAreForwarded() {
        assertThat(http.exchange("/vendor/x", HttpMethod.POST, new HttpEntity<>("{}", jsonHeaders()), String.class)
                .getStatusCode().value()).isEqualTo(404);
        assertThat(CALLS.get()).isZero();
    }

    @Test
    void nonJsonPathsForwardUploadsButStillCheckTheQuery() {
        HttpHeaders h = new HttpHeaders();
        h.set(HttpHeaders.CONTENT_TYPE, "application/octet-stream");
        assertThat(http.exchange("/v4/documents/upload", HttpMethod.POST, new HttpEntity<>("binary", h), String.class)
                .getStatusCode().value()).isEqualTo(200);
        assertThat(CALLS.get()).isEqualTo(1);

        CALLS.set(0);
        assertRejected(http.exchange("/v4/documents/upload?customerNumber=1", HttpMethod.POST,
                new HttpEntity<>("binary", h), String.class), 400);
    }

    @Test
    void healthProbeIsUp() {
        ResponseEntity<String> res = http.getForEntity("/actuator/health", String.class);
        assertThat(res.getStatusCode().value()).isEqualTo(200);
        assertThat(res.getBody()).contains("UP");
    }

    private static HttpHeaders jsonHeaders() {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_JSON);
        return h;
    }
}
