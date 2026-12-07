import com.tokenization.tokenbroker.client.BrokerClient;
import com.tokenization.tokenbroker.client.Tls;
import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.types.IdentifierTypes;

import javax.net.ssl.SSLContext;
import java.nio.file.Path;

/**
 * Manual bank-side test client for TESTING_GUIDE.md. Plays two banks (SCB and NIC) against a running broker.
 *
 * Environment:
 *   BROKER_URL            e.g. http://127.0.0.1:8095 or https://localhost:8443
 *   SCB_KEY, NIC_KEY      API keys printed by add-bank
 *   For mTLS (optional):  SCB_P12, NIC_P12 (bank key stores), P12_PASSWORD, BROKER_CA (PEM of the broker's certificate)
 *
 * Run from the project folder after ./mvnw package (see TESTING_GUIDE.md, "The test client"):
 *   java -cp "target/classes<sep>$(cat target/cp.txt)" testing/BrokerDemo.java [mobile]
 */
public class BrokerDemo {

    public static void main(String[] args) {
        String url = env("BROKER_URL");
        String mobile = args.length > 0 ? args[0] : "9812345678";
        IdentifierTypes types = IdentifierTypes.load(null);
        BrokerClient scb = client(url, env("SCB_KEY"), System.getenv("SCB_P12"), types);
        BrokerClient nic = client(url, env("NIC_KEY"), System.getenv("NIC_P12"), types);

        check("SCB registers " + mobile, () -> scb.globalToken("MOBILE", mobile));
        check("NIC registers the same number", () -> nic.globalToken("MOBILE", mobile));
        check("NIC registers another number", () -> nic.globalToken("MOBILE", "9851111111"));
        check("SCB sends an invalid mobile (leading space)", () -> scb.globalToken("MOBILE", " " + mobile));
        check("SCB sends an unknown type", () -> scb.globalToken("EMAIL", "a@b.c"));
        check("SCB's key used with NIC's identity", () -> client(url, env("SCB_KEY"), System.getenv("NIC_P12"), types).globalToken("MOBILE", mobile));
        check("Wrong API key", () -> client(url, "tbk_wrong_key", System.getenv("SCB_P12"), types).globalToken("MOBILE", mobile));
        check("Broker unreachable", () -> client(url.replaceAll(":\\d+", ":1"), env("SCB_KEY"), System.getenv("SCB_P12"), types).globalToken("MOBILE", mobile));
    }

    private static BrokerClient client(String url, String key, String p12, IdentifierTypes types) {
        if (p12 == null || p12.isBlank()) return new BrokerClient(url, key, types);
        String ca = System.getenv("BROKER_CA");
        SSLContext tls = Tls.mutual(Path.of(p12), env("P12_PASSWORD").toCharArray(), ca == null ? null : Path.of(ca), null);
        return new BrokerClient(url, key, types, tls);
    }

    interface Call { Object run(); }

    private static void check(String name, Call call) {
        try {
            System.out.printf("%-48s -> %s%n", name, call.run());
        } catch (ApiException e) {
            System.out.printf("%-48s -> ApiException %d: %s%s%n", name, e.status(), e.getMessage(),
                    e.apiErrors() == null ? "" : " " + e.apiErrors());
        } catch (RuntimeException e) {
            System.out.printf("%-48s -> %s: %s%n", name, e.getClass().getSimpleName(), e.getMessage());
        }
    }

    private static String env(String name) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) throw new IllegalStateException("Set " + name);
        return v;
    }
}
