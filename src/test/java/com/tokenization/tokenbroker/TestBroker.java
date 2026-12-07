package com.tokenization.tokenbroker;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.broker.BankDirectory;
import com.tokenization.tokenbroker.broker.TokenRegistry;
import com.tokenization.tokenbroker.client.BrokerClient;
import com.tokenization.tokenbroker.keys.WrappedFileKeyProvider;
import com.tokenization.tokenbroker.types.IdentifierTypes;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Starts a real broker on a random port that stores everything under one directory, so starting twice on it is a restart. */
public final class TestBroker implements AutoCloseable {

    public static final String MASTER = randomHex(32);
    public static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    /** @param args extra Spring arguments, e.g. TLS settings */
    public record Options(List<String> banks, int ratePerMinute, long dailyIssueCap, Map<String, String> keys, List<String> args) {
        public static Options defaults() { return new Options(List.of("SCB", "NIC"), 60, 1000, null, List.of()); }
        public Options rate(int r) { return new Options(banks, r, dailyIssueCap, keys, args); }
        public Options cap(long c) { return new Options(banks, ratePerMinute, c, keys, args); }
        public Options keys(Map<String, String> k) { return new Options(banks, ratePerMinute, dailyIssueCap, k, args); }
        public Options args(String... a) { return new Options(banks, ratePerMinute, dailyIssueCap, keys, List.of(a)); }
    }

    public final Path dir;
    public final Map<String, String> keys;
    public final String url;
    public final IdentifierTypes types = IdentifierTypes.load(null);
    private final ConfigurableApplicationContext ctx;

    private TestBroker(Path dir, Map<String, String> keys, ConfigurableApplicationContext ctx) {
        this.dir = dir;
        this.keys = keys;
        this.ctx = ctx;
        boolean tls = ctx.getEnvironment().getProperty("server.ssl.enabled", Boolean.class, false);
        this.url = (tls ? "https" : "http") + "://127.0.0.1:" + ((WebServerApplicationContext) ctx).getWebServer().getPort();
    }

    public static TestBroker start(Path dir) {
        return start(dir, Options.defaults());
    }

    public static TestBroker start(Path dir, Options o) {
        Map<String, String> keys = o.keys() != null ? o.keys() : writeBanks(dir, o.banks(), o.ratePerMinute(), o.dailyIssueCap());
        Path keyFile = dir.resolve("oprf-key.wrapped.json");
        new WrappedFileKeyProvider(keyFile, MASTER).privateKey(true);
        List<String> args = new java.util.ArrayList<>(List.of(
                "--server.port=0",
                "--broker.banks-file=" + dir.resolve("banks.json"),
                "--broker.db-file=" + dir.resolve("registry.db"),
                "--broker.key-provider=file",
                "--broker.key-file=" + keyFile,
                "--broker.master-key=" + MASTER,
                "--logging.level.root=WARN"));
        // an extra argument replaces the default with the same name (Spring would join duplicates with a comma)
        var overridden = o.args().stream().map(a -> a.substring(0, a.indexOf('=') < 0 ? a.length() : a.indexOf('='))).toList();
        args.removeIf(a -> overridden.contains(a.substring(0, a.indexOf('='))));
        args.addAll(o.args());
        ConfigurableApplicationContext ctx = new SpringApplicationBuilder(TokenBrokerApplication.class).run(args.toArray(String[]::new));
        return new TestBroker(dir, keys, ctx);
    }

    /** Creates banks.json with one API key per bank and returns the keys. */
    public static Map<String, String> writeBanks(Path dir, List<String> codes, int rate, long cap) {
        Map<String, String> keys = new LinkedHashMap<>();
        Map<String, Object> banks = new LinkedHashMap<>();
        for (String code : codes) {
            byte[] raw = new byte[24];
            new SecureRandom().nextBytes(raw);
            String key = "tbk_" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
            keys.put(code, key);
            banks.put(code, Map.of("keySha256", HexFormat.of().formatHex(BankDirectory.sha256(key)), "ratePerMinute", rate, "dailyIssueCap", cap));
        }
        try {
            new ObjectMapper().writeValue(dir.resolve("banks.json").toFile(), banks);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return keys;
    }

    public static Path newDir() {
        try {
            return Files.createTempDirectory("broker-test-");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public BrokerClient client(String bank) {
        return new BrokerClient(url, keys.get(bank), types);
    }

    public TokenRegistry registry() {
        return ctx.getBean(TokenRegistry.class);
    }

    /** Raw POST with an optional Authorization header value. */
    public HttpResponse<String> post(String path, String authorization, String body) {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url + path))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body));
        if (authorization != null) b.header("Authorization", authorization);
        return send(b.build());
    }

    public HttpResponse<String> postAs(String bank, String path, String body) {
        return post(path, "Bearer " + keys.get(bank), body);
    }

    public static HttpResponse<String> send(HttpRequest req) {
        try {
            return HTTP.send(req, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() {
        ctx.close();
    }

    private static String randomHex(int bytes) {
        byte[] b = new byte[bytes];
        new SecureRandom().nextBytes(b);
        return HexFormat.of().formatHex(b);
    }
}
