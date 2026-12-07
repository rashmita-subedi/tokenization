package com.tokenization.tokenbroker.broker;

import com.tokenization.tokenbroker.config.BrokerProperties;
import org.springframework.boot.web.server.Ssl;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Start-up checks that make an unsafe deployment fail instead of running.
 *
 * <p>Always: no plain HTTP on a network interface (only on loopback), unless ALLOW_PLAIN_HTTP=true is set on purpose,
 * for example behind a TLS-terminating proxy on the same host.
 *
 * <p>With BROKER_PRODUCTION=true, additionally: TLS on, client certificates required (mTLS), the key from OpenBao over
 * https (never the dev key file), every bank's client certificate pinned, and no ALLOW_PLAIN_HTTP.
 */
public final class ProductionGuard {

    private ProductionGuard() { }

    /** @throws IllegalStateException listing every violation */
    public static void check(BrokerProperties p, InetAddress bindAddress, Ssl ssl, BankDirectory banks) {
        List<String> problems = new ArrayList<>();
        boolean tls = ssl != null && ssl.isEnabled();
        boolean loopback = bindAddress != null && bindAddress.isLoopbackAddress();

        if (!tls && !loopback && !p.allowPlainHttp()) {
            problems.add("plain HTTP on " + (bindAddress == null ? "all interfaces" : bindAddress.getHostAddress())
                    + ": enable TLS (TLS_ENABLED=true, TLS_KEYSTORE, TLS_KEYSTORE_PASSWORD), bind to 127.0.0.1, or set ALLOW_PLAIN_HTTP=true "
                    + "only when a TLS proxy on the same host terminates the connection");
        }
        if (p.production()) {
            if (!tls) problems.add("TLS is off (TLS_ENABLED=true)");
            if (ssl == null || ssl.getClientAuth() != Ssl.ClientAuth.NEED) {
                problems.add("client certificates are not required (TLS_CLIENT_AUTH=need, TLS_TRUSTSTORE with the bank CA or bank certificates)");
            }
            if (p.allowPlainHttp()) problems.add("ALLOW_PLAIN_HTTP must not be set in production");
            String provider = p.keyProvider() == null ? "file" : p.keyProvider().toLowerCase(Locale.ROOT);
            if (!provider.equals("openbao")) {
                problems.add("KEY_PROVIDER=" + provider + " is for development; use KEY_PROVIDER=openbao");
            } else if (p.openbao() == null || p.openbao().addr() == null || !p.openbao().addr().toLowerCase(Locale.ROOT).startsWith("https://")) {
                problems.add("BAO_ADDR must be an https:// URL");
            }
            List<String> unpinned = banks.banks().stream().filter(b -> b.certSha256() == null).map(BankDirectory.Bank::code).toList();
            if (!unpinned.isEmpty()) {
                problems.add("banks without a pinned client certificate (certSha256): " + String.join(", ", unpinned)
                        + " (re-add with: add-bank <CODE> --cert=<bank-cert.pem>)");
            }
        }
        if (!problems.isEmpty()) {
            throw new IllegalStateException("Refusing to start" + (p.production() ? " in production mode" : "") + ":\n  - "
                    + String.join("\n  - ", problems));
        }
    }
}
