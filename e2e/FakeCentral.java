import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.io.FileInputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Stand-in for central (foneloan-customer-be) over HTTPS, for the end-to-end test. Echoes every request body back as
 * {"statusCode":200,"message":"ok","data":<body>} and records it; GET /__received returns everything it was sent, so
 * the test can prove central only ever received tokens.
 *
 *   java FakeCentral.java <port> <server.p12> <password>     HTTPS (the end-to-end test)
 *   java FakeCentral.java <port>                              plain HTTP on localhost (manual testing)
 */
public class FakeCentral {
    public static void main(String[] args) throws Exception {
        List<String> received = new CopyOnWriteArrayList<>();
        InetSocketAddress at = new InetSocketAddress("127.0.0.1", Integer.parseInt(args[0]));
        com.sun.net.httpserver.HttpServer server;
        if (args.length >= 3) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (FileInputStream in = new FileInputStream(args[1])) { ks.load(in, args[2].toCharArray()); }
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, args[2].toCharArray());
            SSLContext ssl = SSLContext.getInstance("TLS");
            ssl.init(kmf.getKeyManagers(), null, null);
            HttpsServer https = HttpsServer.create(at, 0);
            https.setHttpsConfigurator(new HttpsConfigurator(ssl));
            server = https;
        } else {
            server = com.sun.net.httpserver.HttpServer.create(at, 0);
        }
        server.createContext("/", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String reply;
            if (ex.getRequestURI().getPath().equals("/__received")) {
                reply = "[" + String.join(",", received) + "]";
            } else {
                received.add(body.isEmpty() ? "null" : body);
                reply = "{\"statusCode\":200,\"message\":\"ok\",\"data\":" + (body.isEmpty() ? "null" : body) + "}";
            }
            byte[] out = reply.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        server.start();
        System.out.println("fake central listening on " + (args.length >= 3 ? "https" : "http") + "://localhost:" + args[0]);
    }
}
