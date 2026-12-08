import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.FileInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;

/**
 * A tiny curl for manual testing of the end-to-end setup (run-e2e.sh --keep). Windows curl (Schannel) cannot present
 * the test client certificates, so this uses Java's TLS, like E2eChecks. Trusts the test CA; presents a client
 * certificate from e2e/work/pki.
 *
 *   java Call.java <workdir> <cert|none> <url> [json body | @file] [Header: value]...
 *
 * With a body it POSTs, without it GETs. Prints the body, then "[HTTP <status>]", or "[TLS REFUSED] <reason>" when
 * the server does not accept the connection.
 */
public class Call {
    public static void main(String[] a) throws Exception {
        String work = a[0], cert = a[1], url = a[2], pw = "changeit";
        String body = null;
        List<String> headers = new ArrayList<>();
        for (int i = 3; i < a.length; i++) {
            if (body == null && headers.isEmpty() && !a[i].matches("^[A-Za-z-]+: .*")) body = a[i];
            else headers.add(a[i]);
        }
        // "@file" reads the body from a file (used by manual-helpers.ps1: PowerShell 5.1 mangles JSON arguments)
        if (body != null && body.startsWith("@")) body = java.nio.file.Files.readString(java.nio.file.Path.of(body.substring(1)));
        KeyStore trust = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(work + "/pki/trust.p12")) { trust.load(in, pw.toCharArray()); }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        KeyManagerFactory kmf = null;
        if (!cert.equals("none")) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (FileInputStream in = new FileInputStream(work + "/pki/" + cert + ".p12")) { ks.load(in, pw.toCharArray()); }
            kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, pw.toCharArray());
        }
        SSLContext ssl = SSLContext.getInstance("TLS");
        ssl.init(kmf == null ? null : kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        HttpClient client = HttpClient.newBuilder().sslContext(ssl).build();

        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url));
        if (body != null) b.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body));
        for (String h : headers) {
            int c = h.indexOf(": ");
            b.header(h.substring(0, c), h.substring(c + 2));
        }
        try {
            HttpResponse<String> r = client.send(b.build(), HttpResponse.BodyHandlers.ofString());
            System.out.println(r.body());
            System.out.println("[HTTP " + r.statusCode() + "]");
        } catch (java.io.IOException e) {
            System.out.println("[TLS REFUSED] " + e);
        }
    }
}
