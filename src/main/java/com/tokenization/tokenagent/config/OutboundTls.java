package com.tokenization.tokenagent.config;

import com.tokenization.tokenbroker.client.Tls;

import javax.net.ssl.SSLContext;
import java.net.URI;
import java.nio.file.Path;
import java.util.Locale;

/** Builds client TLS contexts for the agent's outbound calls (bank vault, token broker). */
public final class OutboundTls {

    private OutboundTls() { }

    /** mTLS when a key store is given, otherwise only the trust store; null (JVM defaults) when neither is set. */
    public static SSLContext context(AgentProperties.TlsFiles tls) {
        if (tls == null) return null;
        char[] trustPw = tls.trustStorePassword() == null ? null : tls.trustStorePassword().toCharArray();
        Path trust = tls.hasTrustStore() ? Path.of(tls.trustStore()) : null;
        if (tls.hasKeyStore()) {
            char[] pw = tls.keyStorePassword() == null ? new char[0] : tls.keyStorePassword().toCharArray();
            return Tls.mutual(Path.of(tls.keyStore()), pw, trust, trustPw);
        }
        return trust == null ? null : Tls.trusting(trust, trustPw);
    }

    /** https://, or http:// to this machine only: PI and API keys must not cross the network in clear. */
    public static void requireSecureUrl(String what, String url) {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(what + " is not a valid URL");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (uri.getHost() == null || !(scheme.equals("https") || (scheme.equals("http") && Tls.isLoopback(uri)))) {
            throw new IllegalStateException(what + " must be https:// (plain http:// is only allowed to localhost)");
        }
    }

    public static boolean isHttps(String url) {
        return url != null && url.trim().toLowerCase(Locale.ROOT).startsWith("https://");
    }
}
