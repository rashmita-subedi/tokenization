package com.tokenization.tokenagent.support;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Central for tests: records every body it receives and echoes it back as {"statusCode":200,"data":<body>}. */
public final class FakeCentral implements AutoCloseable {

    private final HttpServer server;
    public final List<String> received = new CopyOnWriteArrayList<>();
    /** When set, central answers with this body instead of echoing the request. */
    public volatile String reply;

    public FakeCentral() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            received.add(body);
            String fixed = reply;
            byte[] resp = (fixed != null ? fixed : "{\"statusCode\":200,\"message\":\"ok\",\"data\":" + (body.isEmpty() ? "null" : body) + "}")
                    .getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, resp.length);
            ex.getResponseBody().write(resp);
            ex.close();
        });
        server.start();
    }

    public String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    public String last() {
        return received.isEmpty() ? null : received.get(received.size() - 1);
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
