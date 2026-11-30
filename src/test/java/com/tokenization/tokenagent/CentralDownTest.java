package com.tokenization.tokenagent;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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
import java.net.ServerSocket;
import java.nio.file.Files;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Central not running: client gets a 503 in the v4 envelope instead of Spring's default 500 page. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class CentralDownTest {

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws IOException {
        int closedPort;
        try (ServerSocket s = new ServerSocket(0)) { closedPort = s.getLocalPort(); }
        r.add("agent.central.base-url", () -> "http://127.0.0.1:" + closedPort);
        r.add("agent.keys.local-file", () -> createTempKeys());
        r.add("spring.datasource.url", () -> "jdbc:h2:mem:vault-down;DB_CLOSE_DELAY=-1");
    }

    private static String createTempKeys() {
        try {
            return Files.createTempDirectory("token-agent-down").resolve("keys.properties").toString();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Autowired TestRestTemplate http;
    @Autowired ObjectMapper mapper;

    @Test
    void centralUnreachableGives503InV4Envelope() throws Exception {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> res = http.postForEntity("/v4/customer/registration",
                new HttpEntity<>(Map.of("customerNumber", "9845567548", "bankCode", "NARBNPKA"), h), String.class);

        assertThat(res.getStatusCode().value()).isEqualTo(503);
        JsonNode body = mapper.readTree(res.getBody());
        ProxyEndToEndTest.assertV4Envelope(body, "SERVICE_UNAVAILABLE", 503, "SERVER_ERROR", 50, "Server error");
        assertThat(body.get("message").asText())
                .isEqualTo("Could not connect to external service at the moment.Please try in some time.");
    }
}
