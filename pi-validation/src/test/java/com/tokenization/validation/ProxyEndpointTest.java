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
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/** /v*\/** behaves like the tokenization agent's proxy, except valid bodies reach central unchanged (no tokens). */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "validation.echo-rejected-value=true")
class ProxyEndpointTest {

    /** Fake central: records what it received and echoes it back. */
    static final HttpServer CENTRAL;
    static final AtomicReference<String> RECEIVED_BODY = new AtomicReference<>();
    static final AtomicReference<String> RECEIVED_AUTH = new AtomicReference<>();
    static final AtomicInteger CALLS = new AtomicInteger();

    static {
        try {
            CENTRAL = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            CENTRAL.createContext("/", exchange -> {
                CALLS.incrementAndGet();
                String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                RECEIVED_BODY.set(body);
                RECEIVED_AUTH.set(exchange.getRequestHeaders().getFirst("Authorization"));
                String uri = exchange.getRequestURI().getPath();
                int status = 200;
                String json = "{\"statusCode\":200,\"message\":\"ok\",\"data\":" + body + "}";
                if (uri.startsWith("/v4/missing")) {
                    status = 404;
                    json = "{\"timestamp\":\"2026-11-26T10:13:44.556+00:00\",\"status\":404,\"error\":\"Not Found\","
                            + "\"trace\":\"org.springframework.web.servlet.resource.NoResourceFoundException: ...\","
                            + "\"message\":\"No static resource v4/missing.\",\"path\":\"" + uri + "\"}";
                } else if (uri.startsWith("/v4/central-rejects")) {
                    status = 400;
                    json = "{\"status\":\"BAD_REQUEST\",\"statusCode\":400,\"series\":\"CLIENT_ERROR\",\"code\":41,"
                            + "\"phrase\":\"Validation error\",\"message\":\"Request body is invalid.\","
                            + "\"error\":{\"title\":\"ERROR\",\"message\":\"Request body is invalid.\",\"apiErrors\":"
                            + "[{\"field\":\"channel\",\"rejectedValue\":null,\"message\":\"must not be null\"}]},"
                            + "\"timestamp\":\"26-11-2026 03:45:20 PM\"}";
                }
                byte[] resp = json.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(status, resp.length);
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
        RECEIVED_BODY.set(null);
    }

    private ResponseEntity<String> post(String path, Object body, Map<String, String> headers) {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_JSON);
        headers.forEach(h::add);
        return http.postForEntity(path, new HttpEntity<>(body, h), String.class);
    }

    static void assertV4Envelope(JsonNode b, String status, int statusCode, String series, int code, String phrase) {
        assertThat(b.get("status").asText()).isEqualTo(status);
        assertThat(b.get("statusCode").asInt()).isEqualTo(statusCode);
        assertThat(b.get("series").asText()).isEqualTo(series);
        assertThat(b.get("code").asInt()).isEqualTo(code);
        assertThat(b.get("phrase").asText()).isEqualTo(phrase);
    }

    @Test
    void validRequestIsForwardedUnchanged() throws Exception {
        ResponseEntity<String> res = post("/v4/customer/registration",
                Map.of("customerNumber", "9845567548", "bankCode", "NARBNPKA", "email", "ram@example.com"),
                Map.of("Authorization", "HmacSHA512 key:nonce:digest"));

        assertThat(res.getStatusCode().value()).isEqualTo(200);
        assertThat(CALLS.get()).isEqualTo(1);
        JsonNode sent = mapper.readTree(RECEIVED_BODY.get());
        assertThat(sent.get("customerNumber").asText()).isEqualTo("9845567548");   // real value, not a token
        assertThat(sent.get("email").asText()).isEqualTo("ram@example.com");
        assertThat(RECEIVED_AUTH.get()).isEqualTo("HmacSHA512 key:nonce:digest");
        assertThat(mapper.readTree(res.getBody()).at("/data/customerNumber").asText()).isEqualTo("9845567548");
    }

    @Test
    void invalidMobileIsRejected_andNeverReachesCentral() throws Exception {
        ResponseEntity<String> res = post("/v4/customer/registration",
                Map.of("customerNumber", "1234", "bankCode", "NARBNPKA"), Map.of());

        assertThat(res.getStatusCode().value()).isEqualTo(400);
        assertThat(CALLS.get()).isZero();
        JsonNode body = mapper.readTree(res.getBody());
        assertV4Envelope(body, "BAD_REQUEST", 400, "CLIENT_ERROR", 41, "Validation error");
        assertThat(body.get("message").asText()).isEqualTo("Request body is invalid.");
        JsonNode e = body.at("/error/apiErrors/0");
        assertThat(e.get("field").asText()).isEqualTo("customerNumber");
        assertThat(e.get("rejectedValue").asText()).isEqualTo("1234");
        assertThat(e.get("message").asText()).isEqualTo("Please enter a valid mobile number.");
    }

    @Test
    void everyInvalidPiFieldIsListed() throws Exception {
        ResponseEntity<String> res = post("/v4/customer/registration",
                Map.of("customerNumber", "1", "email", "bad", "accountNumber", "#"), Map.of());
        assertThat(res.getStatusCode().value()).isEqualTo(400);
        assertThat(CALLS.get()).isZero();
        JsonNode errors = mapper.readTree(res.getBody()).at("/error/apiErrors");
        assertThat(errors.findValuesAsText("field")).containsExactlyInAnyOrder("customerNumber", "email", "accountNumber");
    }

    @Test
    void malformedJsonIsRejected_andNeverReachesCentral() throws Exception {
        ResponseEntity<String> res = post("/v4/customer/registration", "{\"customerNumber\":", Map.of());
        assertThat(res.getStatusCode().value()).isEqualTo(400);
        assertThat(CALLS.get()).isZero();
        assertThat(mapper.readTree(res.getBody()).get("message").asText()).isEqualTo("Malformed JSON request");
    }

    @Test
    void centralNotFoundIsWrappedInV4Envelope() throws Exception {
        ResponseEntity<String> res = post("/v4/missing/endpoint", Map.of("bankCode", "NARBNPKA"), Map.of());
        assertThat(res.getStatusCode().value()).isEqualTo(404);
        JsonNode body = mapper.readTree(res.getBody());
        assertV4Envelope(body, "NOT_FOUND", 404, "CLIENT_ERROR", 41, "Validation error");
        assertThat(body.get("message").asText()).isEqualTo("No API found for POST /v4/missing/endpoint.");
        assertThat(res.getBody()).doesNotContain("trace", "NoResourceFoundException");
    }

    @Test
    void centralServerResponseErrorsPassThroughUnchanged() throws Exception {
        ResponseEntity<String> res = post("/v4/central-rejects", Map.of("bankCode", "NARBNPKA"), Map.of());
        assertThat(res.getStatusCode().value()).isEqualTo(400);
        JsonNode body = mapper.readTree(res.getBody());
        assertThat(body.at("/error/apiErrors/0/field").asText()).isEqualTo("channel");
        assertThat(body.get("timestamp").asText()).isEqualTo("26-11-2026 03:45:20 PM");
    }
}
