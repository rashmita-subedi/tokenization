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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The checks of the end-to-end test (run-e2e.sh starts everything first). Talks to the real services over TLS with
 * client certificates, exactly as a bank's client module would. Prints PASS/FAIL per check; exit code = failures.
 *
 *   java E2eChecks.java <workdir> <phase>        phase: main | backfill
 */
public class E2eChecks {

    static final String PW = "changeit";
    static String work;
    static int failures;
    static HttpClient centralView;      // any trusted client works for the fake central

    public static void main(String[] args) throws Exception {
        work = args[0];
        centralView = client("client-module");
        switch (args[1]) {
            case "main" -> main();
            case "seed" -> seed(args[2], args[3], args[4]);
            case "register" -> register(args[2], args[3], Integer.parseInt(args[4]), args[5]);
            default -> backfill(args[2], args[3]);
        }
        System.out.println(failures == 0 ? "ALL CHECKS PASSED" : failures + " CHECK(S) FAILED");
        System.exit(failures);
    }

    static void main() throws Exception {
        HttpClient scb = client("client-module"), nic = client("client-module");
        String scbAgent = "https://localhost:" + env("AGENT_SCB_PORT"), nicAgent = "https://localhost:" + env("AGENT_NIC_PORT");
        String real = "9841234567";

        Resp a = post(scb, scbAgent + "/v4/customer/registration", registration(real), null);
        check("SCB registration through SCB's agent", a.status == 200, a.body);
        String atScb = lastCentral("customerNumber"), gid = lastCentral("globalCustomerId");
        Resp b = post(nic, nicAgent + "/v4/customer/registration", registration("+977 984-123-4567"), null);
        check("NIC registration of the same person, typed differently", b.status == 200, b.body);
        String atNic = lastCentral("customerNumber"), gidNic = lastCentral("globalCustomerId");
        check("central gets ONE globalCustomerId for the person from both banks (" + gid + ")", !gid.isEmpty() && gid.equals(gidNic) && !gid.equals(real), gid + " vs " + gidNic);
        check("customerNumber is each bank's own token (SCB " + atScb + ", NIC " + atNic + ")", !atScb.equals(atNic) && !atScb.equals(gid), atScb + " vs " + atNic);
        check("both pass central's own mobile rule", atScb.matches("^9[6-8][0-9]{8}$") && gid.matches("^9[6-8][0-9]{8}$"), atScb + " " + gid);
        check("central never received the real number", !centralReceived().contains(real) && !centralReceived().contains("984-123-4567"), "");
        check("SCB's client module gets the real number back", field(a.body, "customerNumber").equals(real), a.body);
        check("the globalCustomerId in the answer is left as it is", field(a.body, "globalCustomerId").equals(gid), a.body);

        post(scb, scbAgent + "/v4/customer/registration", registration("9847654321"), null);
        check("a different person gets a different globalCustomerId", !lastCentral("globalCustomerId").equals(gid), "");
        Resp forged = post(scb, scbAgent + "/v4/customer/registration", registration(real).replace("{", "{\"globalCustomerId\":\"9600000000\","), null);
        check("a globalCustomerId sent by the caller is replaced by the agent's own", forged.status == 200 && lastCentral("globalCustomerId").equals(gid), forged.body);

        Resp tok = post(scb, scbAgent + "/agent/tokenize", "{\"type\":\"MOBILE\",\"value\":\"" + real + "\"}", "Bearer " + env("AGENT_TOKENIZE_KEY"));
        check("/agent/tokenize with the client module's key gives the same token and globalCustomerId",
                tok.status == 200 && field(tok.body, "token").equals(atScb) && field(tok.body, "globalCustomerId").equals(gid), tok.body);
        Resp anon = post(scb, scbAgent + "/agent/tokenize", "{\"type\":\"MOBILE\",\"value\":\"" + real + "\"}", null);
        check("/agent/tokenize without an API key is refused (401)", anon.status == 401, anon.body);
        Resp reveal = post(scb, scbAgent + "/agent/reveal", "{\"token\":\"" + atScb + "\",\"purpose\":\"OTP\"}",
                "Bearer " + env("AGENT_REVEAL_KEY"), "X-Actor", "otp-sender");
        check("/agent/reveal for OTP through the bank vault returns the number", reveal.status == 200 && field(reveal.body, "value").equals(real), reveal.body);
        Resp wrongRole = post(scb, scbAgent + "/agent/reveal", "{\"token\":\"" + atScb + "\",\"purpose\":\"OTP\"}",
                "Bearer " + env("AGENT_TOKENIZE_KEY"), "X-Actor", "x");
        check("the client module's key may not reveal (403)", wrongRole.status == 403, wrongRole.body);

        check("no client certificate: the agent refuses the TLS connection", refused(client(null), scbAgent + "/v4/customer/registration"), "");
        check("a certificate from an unknown CA: refused", refused(client("rogue"), scbAgent + "/v4/customer/registration"), "");
        check("the bank vault refuses a caller without a certificate", refused(client(null), "https://localhost:" + env("VAULT_SCB_PORT") + "/v1/lookup"), "");
        check("the broker refuses a caller without a certificate", refused(client(null), "https://localhost:" + env("BROKER_PORT") + "/oprf/evaluate"), "");

        String validation = "https://localhost:" + env("VALIDATION_PORT");
        int before = centralCount();
        Resp invalid = post(scb, validation + "/v4/customer/registration", registration("12345"), null);
        check("validation proxy: invalid mobile gets 400 and goes nowhere", invalid.status == 400 && centralCount() == before, invalid.body);
        Resp valid = post(scb, validation + "/v4/customer/registration", registration(real), null);
        check("validation proxy -> SCB agent -> central: still the same token and globalCustomerId",
                valid.status == 200 && lastCentral("customerNumber").equals(atScb) && lastCentral("globalCustomerId").equals(gid), valid.body);
    }

    /** Stores a value in NIC's vault under a bank-local token, as the agent did before cross-bank matching was on. */
    static void seed(String localToken, String value, String vaultKey) throws Exception {
        Resp r = post(client("agent-nic"), "https://localhost:" + env("VAULT_NIC_PORT") + "/v1/tokens",
                "{\"type\":\"MOBILE\",\"value\":\"" + value + "\",\"token\":\"" + localToken + "\"}", "Bearer " + vaultKey);
        check("NIC vault holds " + value + " under the bank-local token " + localToken, r.status == 201, r.body);
    }

    /** After the backfill command: the pre-broker value keeps its bank token and now has its global customer ID. */
    static void backfill(String localToken, String value) throws Exception {
        String mapping = java.nio.file.Files.readString(java.nio.file.Path.of(work, "nic-mapping.csv"));
        Resp nicTok = post(client("client-module"), "https://localhost:" + env("AGENT_NIC_PORT") + "/agent/tokenize",
                "{\"type\":\"MOBILE\",\"value\":\"" + value + "\"}", "Bearer " + env("AGENT_TOKENIZE_KEY"));
        String global = field(nicTok.body, "globalCustomerId");
        check("NIC's existing customer keeps its bank token " + localToken, field(nicTok.body, "token").equals(localToken), nicTok.body);
        check("backfill mapping says " + localToken + " -> globalCustomerId " + global, !global.isEmpty() && mapping.contains(localToken + "," + global), mapping);
        Resp scbTok = post(client("client-module"), "https://localhost:" + env("AGENT_SCB_PORT") + "/agent/tokenize",
                "{\"type\":\"MOBILE\",\"value\":\"" + value + "\"}", "Bearer " + env("AGENT_TOKENIZE_KEY"));
        check("after the backfill NIC's existing customer matches SCB (same globalCustomerId)", field(scbTok.body, "globalCustomerId").equals(global), scbTok.body);
    }

    // ------------------------------------------------------------------ helpers

    record Resp(int status, String body) { }

    static String registration(String mobile) {
        return "{\"customerNumber\":\"" + mobile + "\",\"bankCode\":\"NARBNPKA\",\"firstName\":\"Ram\",\"lastName\":\"Sharma\","
                + "\"accountNumber\":\"22334455436\",\"email\":\"ram@example.com\",\"channel\":\"MOBILE_BANKING\"}";
    }

    static Resp post(HttpClient c, String url, String json, String auth, String... headers) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json));
        if (auth != null) b.header("Authorization", auth);
        for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        HttpResponse<String> r = c.send(b.build(), HttpResponse.BodyHandlers.ofString());
        return new Resp(r.statusCode(), r.body());
    }

    static boolean refused(HttpClient c, String url) {
        try {
            post(c, url, "{}", null);
            return false;
        } catch (Exception e) {
            return true;      // handshake failure / connection reset: the server never accepted the request
        }
    }

    static String centralReceived() throws Exception {
        return centralView.send(HttpRequest.newBuilder(URI.create("https://localhost:" + env("CENTRAL_PORT") + "/__received")).GET().build(),
                HttpResponse.BodyHandlers.ofString()).body();
    }

    static int centralCount() throws Exception {
        return centralReceived().split("\"customerNumber\"", -1).length - 1;
    }

    static String lastCentral(String name) throws Exception {
        List<String> all = new ArrayList<>();
        Matcher m = Pattern.compile("\"" + name + "\":\"([^\"]*)\"").matcher(centralReceived());
        while (m.find()) all.add(m.group(1));
        return all.isEmpty() ? "" : all.get(all.size() - 1);
    }

    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\":\"([^\"]*)\"").matcher(json == null ? "" : json);
        return m.find() ? m.group(1) : "";
    }

    /**
     * Registers {@code mobile} through a bank's agent and expects {@code status}. For a refused registration also checks
     * that nothing reached central. Used by the threshold run while share services are taken down.
     */
    static void register(String bank, String mobile, int status, String label) throws Exception {
        String agent = "https://localhost:" + env("AGENT_" + bank + "_PORT");
        int before = centralCount();
        Resp r = post(client("client-module"), agent + "/v4/customer/registration", registration(mobile), null);
        boolean centralOk = status == 200 ? centralCount() == before + 1 : centralCount() == before;
        check(label + " (" + bank + " agent: " + status + (status == 200 ? "" : ", nothing sent to central") + ")",
                r.status == status && centralOk, r.status + " " + r.body);
    }

    static void check(String name, boolean ok, String detail) {
        System.out.println((ok ? "PASS  " : "FAIL  ") + name + (ok || detail.isEmpty() ? "" : "\n      " + detail));
        if (!ok) failures++;
    }

    static String env(String n) {
        String v = System.getenv(n);
        if (v == null) throw new IllegalStateException("missing " + n);
        return v;
    }

    /** mTLS client presenting {@code <name>.p12} (null = no certificate), trusting only the test CA. */
    static HttpClient client(String name) {
        try {
            KeyStore trust = KeyStore.getInstance("PKCS12");
            try (FileInputStream in = new FileInputStream(work + "/pki/trust.p12")) { trust.load(in, PW.toCharArray()); }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trust);
            KeyManagerFactory kmf = null;
            if (name != null) {
                KeyStore ks = KeyStore.getInstance("PKCS12");
                try (FileInputStream in = new FileInputStream(work + "/pki/" + name + ".p12")) { ks.load(in, PW.toCharArray()); }
                kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                kmf.init(ks, PW.toCharArray());
            }
            SSLContext ssl = SSLContext.getInstance("TLS");
            ssl.init(kmf == null ? null : kmf.getKeyManagers(), tmf.getTrustManagers(), null);
            return HttpClient.newBuilder().sslContext(ssl).connectTimeout(java.time.Duration.ofSeconds(5)).build();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
