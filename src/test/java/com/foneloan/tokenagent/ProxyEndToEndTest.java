package com.foneloan.tokenagent;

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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ProxyEndToEndTest {

    /** Fake central module: records what it received and echoes it back inside a ServerResponse-like envelope. */
    static final HttpServer CENTRAL;
    static final AtomicReference<String> RECEIVED_BODY = new AtomicReference<>();
    static final AtomicReference<String> RECEIVED_AUTH = new AtomicReference<>();
    static final AtomicReference<String> RECEIVED_QUERY = new AtomicReference<>();
    static final AtomicInteger CALLS = new AtomicInteger();
    static final Path TMP;

    static {
        try {
            TMP = Files.createTempDirectory("token-agent-test");
            CENTRAL = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            CENTRAL.createContext("/", exchange -> {
                CALLS.incrementAndGet();
                String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                RECEIVED_BODY.set(body);
                RECEIVED_AUTH.set(exchange.getRequestHeaders().getFirst("Authorization"));
                RECEIVED_QUERY.set(exchange.getRequestURI().getRawQuery());
                String uri = exchange.getRequestURI().getPath();
                int status = 200;
                String json = "{\"statusCode\":200,\"message\":\"ok\",\"data\":" + body + "}";
                if (uri.startsWith("/v4/missing")) {
                    // What Spring Boot answers for an unmapped path (like foneloan-biz-be on /v4/customer/registration)
                    status = 404;
                    json = "{\"timestamp\":\"2026-11-26T10:13:44.556+00:00\",\"status\":404,\"error\":\"Not Found\","
                            + "\"trace\":\"org.springframework.web.servlet.resource.NoResourceFoundException: ...\","
                            + "\"message\":\"No static resource v4/missing.\",\"path\":\"" + uri + "\"}";
                } else if (uri.startsWith("/v4/central-rejects")) {
                    // Central's own validation error, already a ServerResponse: must pass through as-is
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
        r.add("agent.central.base-url", () -> "http://127.0.0.1:" + CENTRAL.getAddress().getPort());
        r.add("agent.keys.local-file", () -> TMP.resolve("keys.properties").toString());
        r.add("spring.datasource.url", () -> "jdbc:h2:mem:vault;DB_CLOSE_DELAY=-1");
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

    private static Map<String, Object> registration(String mobile) {
        return Map.of(
                "customerNumber", mobile, "accountNumber", "22334455436", "bankCode", "NARBNPKA",
                "firstName", "Ram", "lastName", "Sharma", "accountName", "RAM SHARMA",
                "email", "ram@example.com", "address", "Kathmandu", "branchCode", "001", "channel", "MOBILE_BANKING");
    }

    @Test
    void centralReceivesOnlyTokens_andClientGetsRealValuesBack() throws Exception {
        ResponseEntity<String> res = post("/v4/customer/registration", registration("9845567548"),
                Map.of("Authorization", "HmacSHA512 key:nonce:digest"));

        assertThat(res.getStatusCode().value()).isEqualTo(200);
        String sent = RECEIVED_BODY.get();
        // No real PI crossed to central
        assertThat(sent).doesNotContain("9845567548", "22334455436", "Ram", "Sharma", "ram@example.com", "Kathmandu");
        // Non-PI fields untouched, auth header passed through
        assertThat(sent).contains("NARBNPKA", "MOBILE_BANKING", "001");
        assertThat(RECEIVED_AUTH.get()).isEqualTo("HmacSHA512 key:nonce:digest");

        JsonNode central = mapper.readTree(sent);
        // Tokens still pass central's own validation (unchanged code)
        assertThat(central.get("customerNumber").asText()).matches("^9[6-8][0-9]{8}$").isNotEqualTo("9845567548");
        assertThat(central.get("accountNumber").asText()).matches("^[a-zA-Z0-9-]{1,30}$");

        // Response coming back to the bank's client module is revealed
        JsonNode data = mapper.readTree(res.getBody()).get("data");
        assertThat(data.get("customerNumber").asText()).isEqualTo("9845567548");
        assertThat(data.get("firstName").asText()).isEqualTo("Ram");
        assertThat(data.get("email").asText()).isEqualTo("ram@example.com");
    }

    @Test
    void sameMobileAlwaysGetsSameToken() throws Exception {
        post("/v4/customer/registration", registration("9811111111"), Map.of());
        String first = mapper.readTree(RECEIVED_BODY.get()).get("customerNumber").asText();
        post("/v4/dashboard/detail", Map.of("customerNumber", "981 111 1111", "bankCode", "NARBNPKA"), Map.of());
        String second = mapper.readTree(RECEIVED_BODY.get()).get("customerNumber").asText();
        assertThat(second).isEqualTo(first);
    }

    @Test
    void invalidMobileIsRejectedAtTheProxy_andNeverReachesCentral() throws Exception {
        ResponseEntity<String> res = post("/v4/customer/registration", registration("1234"), Map.of());

        assertThat(res.getStatusCode().value()).isEqualTo(400);
        assertThat(CALLS.get()).isZero();
        JsonNode body = mapper.readTree(res.getBody());
        // Same envelope as foneloan-common RestExceptionHandler#handleValidationExceptions
        assertV4Envelope(body, "BAD_REQUEST", 400, "CLIENT_ERROR", 41, "Validation error");
        assertThat(body.get("message").asText()).isEqualTo("Request body is invalid.");
        assertThat(body.has("data")).isFalse();
        assertThat(body.at("/error/title").asText()).isEqualTo("ERROR");
        JsonNode fieldError = body.at("/error/apiErrors/0");
        assertThat(fieldError.get("field").asText()).isEqualTo("customerNumber");
        assertThat(fieldError.get("rejectedValue").asText()).isEqualTo("1234");
        assertThat(fieldError.get("message").asText()).isEqualTo("Please enter a valid mobile number.");
    }

    @Test
    void everyInvalidPiFieldIsListed() throws Exception {
        ResponseEntity<String> res = post("/v4/customer/registration",
                Map.of("customerNumber", "1", "email", "bad", "accountNumber", "#"), Map.of());

        assertThat(res.getStatusCode().value()).isEqualTo(400);
        JsonNode errors = mapper.readTree(res.getBody()).at("/error/apiErrors");
        assertThat(errors.size()).isEqualTo(3);
        assertThat(errors.findValuesAsText("field")).containsExactlyInAnyOrder("customerNumber", "email", "accountNumber");
    }

    @Test
    void centralNotFoundIsWrappedInV4Envelope_withoutStackTrace() throws Exception {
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
        assertV4Envelope(body, "BAD_REQUEST", 400, "CLIENT_ERROR", 41, "Validation error");
        assertThat(body.at("/error/apiErrors/0/field").asText()).isEqualTo("channel");
        assertThat(body.get("timestamp").asText()).isEqualTo("26-11-2026 03:45:20 PM");
    }

    static void assertV4Envelope(JsonNode body, String status, int statusCode, String series, int code, String phrase) {
        assertThat(body.get("status").asText()).isEqualTo(status);
        assertThat(body.get("statusCode").asInt()).isEqualTo(statusCode);
        assertThat(body.get("series").asText()).isEqualTo(series);
        assertThat(body.get("code").asInt()).isEqualTo(code);
        assertThat(body.get("phrase").asText()).isEqualTo(phrase);
        assertThat(body.get("message").asText()).isNotBlank();
        assertThat(body.get("timestamp").asText()).matches("\\d{2}-\\d{2}-\\d{4} \\d{2}:\\d{2}:\\d{2} (AM|PM)");
    }

    @Test
    void malformedJsonIsRejectedWith400_andNeverReachesCentral() throws Exception {
        // Raw newline inside a string value, e.g. a terminal-wrapped paste
        String broken = "{\"customerNumber\":\"9845567548\",\"accountName\":\"RAM\nSHARMA\"}";
        ResponseEntity<String> res = post("/v4/customer/registration", broken, Map.of());

        assertThat(res.getStatusCode().value()).isEqualTo(400);
        assertThat(CALLS.get()).isZero();
        JsonNode body = mapper.readTree(res.getBody());
        assertV4Envelope(body, "BAD_REQUEST", 400, "CLIENT_ERROR", 41, "Validation error");
        assertThat(body.get("message").asText()).isEqualTo("Malformed JSON request");
        // No stack trace or parser internals leak to the client
        assertThat(res.getBody()).doesNotContain("Jackson", "Exception");
    }

    static final Map<String, String> TOKENIZER = Map.of("Authorization", "Bearer dev-agent-tokenize-key-000000000");
    static final Map<String, String> REVEALER = Map.of("Authorization", "Bearer dev-agent-reveal-key-0000000000", "X-Actor", "sms-sender");
    static final Map<String, String> ADMIN = Map.of("Authorization", "Bearer dev-agent-admin-key-00000000000");

    @Test
    void revealRequiresAllowedPurpose() throws Exception {
        String token = mapper.readTree(post("/agent/tokenize",
                Map.of("type", "MOBILE", "value", "9800000001"), TOKENIZER).getBody()).get("token").asText();

        ResponseEntity<String> ok = post("/agent/reveal", Map.of("token", token, "purpose", "OTP"), REVEALER);
        assertThat(mapper.readTree(ok.getBody()).get("value").asText()).isEqualTo("9800000001");

        ResponseEntity<String> denied = post("/agent/reveal", Map.of("token", token, "purpose", "MARKETING"), REVEALER);
        assertThat(denied.getStatusCode().value()).isEqualTo(403);
    }

    @Test
    void agentApiNeedsAKeyWithTheRightRole() throws Exception {
        Map<String, Object> body = Map.of("type", "MOBILE", "value", "9800000002");
        ResponseEntity<String> anonymous = post("/agent/tokenize", body, Map.of());
        assertThat(anonymous.getStatusCode().value()).isEqualTo(401);
        assertV4Envelope(mapper.readTree(anonymous.getBody()), "UNAUTHORIZED", 401, "CLIENT_ERROR", 41, "Validation error");
        assertThat(post("/agent/tokenize", body, Map.of("Authorization", "Bearer wrong-key-but-long-enough-000")).getStatusCode().value()).isEqualTo(401);

        String token = mapper.readTree(post("/agent/tokenize", body, TOKENIZER).getBody()).get("token").asText();
        // the client module may tokenize but not reveal, rotate keys or read values
        assertThat(post("/agent/reveal", Map.of("token", token, "purpose", "OTP"), Map.of("Authorization", TOKENIZER.get("Authorization"), "X-Actor", "x"))
                .getStatusCode().value()).isEqualTo(403);
        assertThat(post("/agent/admin/rotate/MOBILE", Map.of(), TOKENIZER).getStatusCode().value()).isEqualTo(403);
        assertThat(post("/agent/admin/rotate/MOBILE", Map.of(), REVEALER).getStatusCode().value()).isEqualTo(403);

        // a reveal must say on whose behalf it is, and the answer must not be cached
        ResponseEntity<String> noActor = post("/agent/reveal", Map.of("token", token, "purpose", "OTP"),
                Map.of("Authorization", REVEALER.get("Authorization")));
        assertThat(noActor.getStatusCode().value()).isEqualTo(400);
        assertThat(noActor.getBody()).contains("X-Actor");
        ResponseEntity<String> ok = post("/agent/reveal", Map.of("token", token, "purpose", "OTP"), REVEALER);
        assertThat(ok.getHeaders().getCacheControl()).isEqualTo("no-store");

        // invalid input is reported without echoing the value
        ResponseEntity<String> bad = post("/agent/tokenize", Map.of("type", "MOBILE", "value", "12345"), TOKENIZER);
        assertThat(bad.getStatusCode().value()).isEqualTo(400);
        assertThat(bad.getBody()).doesNotContain("12345");
        assertThat(post("/agent/tokenize", Map.of("type", "PASSPORT", "value", "x"), TOKENIZER).getStatusCode().value()).isEqualTo(400);
        assertThat(post("/agent/reveal", Map.of("token", "9600000000", "purpose", "OTP"), REVEALER).getStatusCode().value()).isEqualTo(404);
    }

    @Test
    void piInTheQueryStringIsTokenized_otherParametersUntouched() throws Exception {
        String sameAsBody = mapper.readTree(post("/agent/tokenize", Map.of("type", "MOBILE", "value", "9845500001"), TOKENIZER)
                .getBody()).get("token").asText();
        ResponseEntity<String> res = http.getForEntity(java.net.URI.create(http.getRootUri() + "/v4/dashboard/detail?customerNumber=984%20550%200001&channel=APP%2BWEB&x"), String.class);

        assertThat(res.getStatusCode().value()).isEqualTo(200);
        assertThat(RECEIVED_QUERY.get()).isEqualTo("customerNumber=" + sameAsBody + "&channel=APP%2BWEB&x")
                .doesNotContain("9845500001", "984%20550");
    }

    @Test
    void invalidOrMalformedQueryPiNeverReachesCentral() throws Exception {
        assertThat(http.getForEntity(java.net.URI.create(http.getRootUri() + "/v4/dashboard/detail?customerNumber=12"), String.class).getStatusCode().value()).isEqualTo(400);
        // sent raw: Java's URI class refuses to build a URI with a bad %-escape, but a client on the network can send one
        java.net.URI root = java.net.URI.create(http.getRootUri());
        try (java.net.Socket s = new java.net.Socket(root.getHost(), root.getPort())) {
            s.getOutputStream().write(("GET /v4/dashboard/detail?customerNumber=%ZZ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            assertThat(new String(s.getInputStream().readAllBytes(), StandardCharsets.US_ASCII)).startsWith("HTTP/1.1 400");
        }
        assertThat(CALLS.get()).isZero();
    }

    @Test
    void numbersAndArraysUnderPiNamesAreTokenizedToo() throws Exception {
        String body = "{\"customerNumber\":9845500002,\"mobileNumber\":[\"9845500003\",9845500004],"
                + "\"accountNumber\":{\"email\":\"n@example.com\"},\"bankCode\":\"NARBNPKA\"}";
        ResponseEntity<String> res = post("/v4/customer/registration", body, Map.of());

        assertThat(res.getStatusCode().value()).isEqualTo(200);
        assertThat(RECEIVED_BODY.get()).doesNotContain("9845500002", "9845500003", "9845500004", "n@example.com");
        JsonNode sent = mapper.readTree(RECEIVED_BODY.get());
        assertThat(sent.get("customerNumber").isTextual()).isTrue();
        assertThat(sent.get("mobileNumber").get(1).asText()).matches("^9[6-8][0-9]{8}$");
        // a boolean is never a valid PI value
        assertThat(post("/v4/customer/registration", "{\"customerNumber\":true}", Map.of()).getStatusCode().value()).isEqualTo(400);
    }

    @Test
    void nonJsonBodiesAreRefused_becausePiInThemCouldNotBeTokenized() throws Exception {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        ResponseEntity<String> form = http.postForEntity("/v4/customer/registration",
                new HttpEntity<>("customerNumber=9845500005", h), String.class);
        assertThat(form.getStatusCode().value()).isEqualTo(415);
        java.net.http.HttpResponse<String> bad = java.net.http.HttpClient.newHttpClient().send(java.net.http.HttpRequest
                .newBuilder(java.net.URI.create(http.getRootUri() + "/v4/customer/registration")).header("Content-Type", "not a media type")
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString("x")).build(), java.net.http.HttpResponse.BodyHandlers.ofString());
        assertThat(bad.statusCode()).as("an unparsable Content-Type is a 415, not a 500").isEqualTo(415);
        assertThat(CALLS.get()).isZero();
    }

    @Test
    void oversizedBodiesAreRefusedBeforeReachingCentral() throws Exception {
        ResponseEntity<String> res = post("/v4/customer/registration", "{\"x\":\"" + "a".repeat(1_100_000) + "\"}", Map.of());
        assertThat(res.getStatusCode().value()).isEqualTo(413);
        assertThat(CALLS.get()).isZero();
    }

    @Test
    void keyRotationKeepsOldTokensReadable() throws Exception {
        String token = mapper.readTree(post("/agent/tokenize",
                Map.of("type", "ACCOUNT", "value", "ACC-778899"), TOKENIZER).getBody()).get("token").asText();

        JsonNode rotated = mapper.readTree(post("/agent/admin/rotate/ACCOUNT", Map.of(), ADMIN).getBody());
        assertThat(rotated.get("currentVersion").asInt()).isGreaterThan(1);

        ResponseEntity<String> ok = post("/agent/reveal", Map.of("token", token, "purpose", "SUPPORT_VIEW"), REVEALER);
        assertThat(mapper.readTree(ok.getBody()).get("value").asText()).isEqualTo("ACC-778899");
    }
}
