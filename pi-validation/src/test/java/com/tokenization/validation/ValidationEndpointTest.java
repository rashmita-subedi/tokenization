package com.tokenization.validation;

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

import static org.assertj.core.api.Assertions.assertThat;

/** The HTTP edge: what a caller sees. The envelope is the one the agent returns today (common ServerResponse). */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"validation.validate-endpoint-enabled=true", "validation.echo-rejected-value=true"})
class ValidationEndpointTest {

    @Autowired TestRestTemplate http;
    @Autowired ObjectMapper mapper;

    private ResponseEntity<String> post(String body, MediaType type, String bankCode) {
        HttpHeaders h = new HttpHeaders();
        if (type != null) h.setContentType(type);
        if (bankCode != null) h.add("X-Bank-Code", bankCode);
        return http.postForEntity("/validate", new HttpEntity<>(body, h), String.class);
    }

    private ResponseEntity<String> post(String body) {
        return post(body, MediaType.APPLICATION_JSON, null);
    }

    private static void assertEnvelope(JsonNode b, String status, int statusCode, String series, int code, String phrase) {
        assertThat(b.get("status").asText()).isEqualTo(status);
        assertThat(b.get("statusCode").asInt()).isEqualTo(statusCode);
        assertThat(b.get("series").asText()).isEqualTo(series);
        assertThat(b.get("code").asInt()).isEqualTo(code);
        assertThat(b.get("phrase").asText()).isEqualTo(phrase);
        assertThat(b.get("timestamp").asText()).matches("\\d{2}-\\d{2}-\\d{4} \\d{2}:\\d{2}:\\d{2} (AM|PM)");
    }

    @Test
    void validRequestIsAccepted() throws Exception {
        ResponseEntity<String> res = post("{\"customerNumber\":\"9812345678\",\"email\":\"ram@example.com\"}");
        assertThat(res.getStatusCode().value()).isEqualTo(200);
        JsonNode b = mapper.readTree(res.getBody());
        assertThat(b.get("status").asText()).isEqualTo("OK");
        assertThat(b.get("message").asText()).isEqualTo("Request is valid.");
    }

    @Test
    void invalidMobileGivesTheV4ValidationEnvelope() throws Exception {
        ResponseEntity<String> res = post("{\"customerNumber\":\"1234\",\"bankCode\":\"NARBNPKA\"}");
        assertThat(res.getStatusCode().value()).isEqualTo(400);
        JsonNode b = mapper.readTree(res.getBody());
        assertEnvelope(b, "BAD_REQUEST", 400, "CLIENT_ERROR", 41, "Validation error");
        assertThat(b.get("message").asText()).isEqualTo("Request body is invalid.");
        assertThat(b.at("/error/title").asText()).isEqualTo("ERROR");
        JsonNode e = b.at("/error/apiErrors/0");
        assertThat(e.get("field").asText()).isEqualTo("customerNumber");
        assertThat(e.get("rejectedValue").asText()).isEqualTo("1234");
        assertThat(e.get("message").asText()).isEqualTo("Please enter a valid mobile number.");
    }

    @Test
    void everyInvalidFieldIsListed() throws Exception {
        ResponseEntity<String> res = post("{\"customerNumber\":\"1\",\"email\":\"bad\",\"accountNumber\":\"#\"}");
        JsonNode errors = mapper.readTree(res.getBody()).at("/error/apiErrors");
        assertThat(errors.size()).isEqualTo(3);
        assertThat(errors.findValuesAsText("field")).containsExactlyInAnyOrder("customerNumber", "email", "accountNumber");
    }

    @Test
    void nestedFieldPath() throws Exception {
        ResponseEntity<String> res = post("{\"applicants\":[{\"mobileNumber\":\"123\"}]}");
        assertThat(mapper.readTree(res.getBody()).at("/error/apiErrors/0/field").asText()).isEqualTo("applicants[0].mobileNumber");
    }

    @Test
    void malformedJsonIsRefusedWithoutLeakingParserInternals() throws Exception {                 // 4.8
        ResponseEntity<String> res = post("{\"customerNumber\":\"98765\n00451\"}");
        assertThat(res.getStatusCode().value()).isEqualTo(400);
        JsonNode b = mapper.readTree(res.getBody());
        assertEnvelope(b, "BAD_REQUEST", 400, "CLIENT_ERROR", 41, "Validation error");
        assertThat(b.get("message").asText()).isEqualTo("Malformed JSON request");
        assertThat(res.getBody()).doesNotContain("Jackson", "Exception", "98765");
    }

    @Test
    void bankCodeHeaderSelectsTheBankMobileRule() throws Exception {
        // NARBNPKA is configured with the same pattern as the default, so a value valid for the default stays valid
        assertThat(post("{\"customerNumber\":\"9612345678\"}", MediaType.APPLICATION_JSON, "NARBNPKA").getStatusCode().value()).isEqualTo(200);
    }

    @Test
    void wrongContentTypeAndEmptyBody() throws Exception {
        ResponseEntity<String> text = post("customerNumber=1", MediaType.TEXT_PLAIN, null);
        assertThat(text.getStatusCode().value()).isEqualTo(415);
        assertEnvelope(mapper.readTree(text.getBody()), "UNSUPPORTED_MEDIA_TYPE", 415, "CLIENT_ERROR", 41, "Validation error");

        ResponseEntity<String> empty = post("", MediaType.APPLICATION_JSON, null);
        assertThat(empty.getStatusCode().value()).isEqualTo(400);
        assertThat(mapper.readTree(empty.getBody()).get("message").asText()).isEqualTo("Request body is required");
    }
}
