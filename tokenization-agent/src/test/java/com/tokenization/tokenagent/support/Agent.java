package com.tokenization.tokenagent.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenagent.TokenizationAgentApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** One running agent (a bank) for tests that need several at once, each with its own database and keys. */
public final class Agent implements AutoCloseable {

    public static final String TOKENIZE_KEY = "dev-agent-tokenize-key-000000000";
    public static final String REVEAL_KEY = "dev-agent-reveal-key-0000000000";
    public static final String ADMIN_KEY = "dev-agent-admin-key-00000000000";

    public record Reply(int status, JsonNode body, String raw) { }

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    public final ConfigurableApplicationContext ctx;
    public final String url;

    private Agent(ConfigurableApplicationContext ctx) {
        this.ctx = ctx;
        this.url = "http://127.0.0.1:" + ((WebServerApplicationContext) ctx).getWebServer().getPort();
    }

    /** Embedded-vault agent with its own H2 database and key file under {@code dir} (reuse dir to "restart" a bank). */
    public static Agent embedded(Path dir, String centralUrl, String... extra) throws IOException {
        Files.createDirectories(dir);
        List<String> args = new ArrayList<>(List.of(
                "--server.port=0", "--server.address=127.0.0.1",
                "--spring.datasource.url=jdbc:h2:file:" + dir.toAbsolutePath().toString().replace('\\', '/') + "/vault",
                "--agent.keys.local-file=" + dir.resolve("keys.properties"),
                "--agent.central.base-url=" + centralUrl,
                "--spring.jmx.enabled=false", "--spring.application.name=agent-" + UUID.randomUUID()));
        args.addAll(List.of(extra));
        return start(args);
    }

    public static Agent start(List<String> args) {
        return new Agent(new SpringApplicationBuilder(TokenizationAgentApplication.class).run(args.toArray(String[]::new)));
    }

    public static String[] broker(FakeBroker broker) {
        return new String[] {"--agent.broker.enabled=true", "--agent.broker.url=" + broker.url(), "--agent.broker.api-key=" + FakeBroker.API_KEY};
    }

    public Reply post(String path, Object body, Map<String, String> headers) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url + path))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body instanceof String s ? s : MAPPER.writeValueAsString(body)));
        headers.forEach(b::header);
        HttpResponse<String> r = HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
        JsonNode json;
        try {
            json = r.body().isEmpty() ? null : MAPPER.readTree(r.body());
        } catch (IOException e) {
            json = null;
        }
        return new Reply(r.statusCode(), json, r.body());
    }

    public Reply register(String mobile) throws Exception {
        return post("/v4/customer/registration", Map.of("customerNumber", mobile, "bankCode", "NARBNPKA",
                "firstName", "Ram", "accountNumber", "ACC-" + mobile.replace(" ", "")), Map.of());
    }

    public String tokenize(String type, String value) throws Exception {
        Reply r = post("/agent/tokenize", Map.of("type", type, "value", value), Map.of("Authorization", "Bearer " + TOKENIZE_KEY));
        if (r.status() != 200) throw new AssertionError("tokenize: " + r.status() + " " + r.raw());
        return r.body().get("token").asText();
    }

    /** The global customer ID /agent/tokenize returns for a value, or null. */
    public String globalId(String type, String value) throws Exception {
        Reply r = post("/agent/tokenize", Map.of("type", type, "value", value), Map.of("Authorization", "Bearer " + TOKENIZE_KEY));
        if (r.status() != 200) throw new AssertionError("tokenize: " + r.status() + " " + r.raw());
        return r.body().hasNonNull("globalCustomerId") ? r.body().get("globalCustomerId").asText() : null;
    }

    @Override
    public void close() {
        ctx.close();
    }
}
