package com.tokenization.tokenbroker.client;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Collection;
import java.util.HexFormat;

/**
 * TLS helpers shared by the bank side ({@link BrokerClient}) and the broker (OpenBao client, add-bank). Plain JDK, no Spring.
 */
public final class Tls {

    private Tls() { }

    /**
     * Context for mutual TLS: presents the bank's certificate from a PKCS#12 key store and trusts the CAs in the trust store
     * (PKCS#12 or a PEM file of certificates). A null trust store means the JVM's default CAs.
     */
    public static SSLContext mutual(Path keyStore, char[] keyStorePassword, Path trustStore, char[] trustStorePassword) {
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(keyStore)) {
                ks.load(in, keyStorePassword);
            }
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, keyStorePassword);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kmf.getKeyManagers(), trustStore == null ? null : trustManagers(trustStore, trustStorePassword), null);
            return ctx;
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read TLS key or trust store: " + e.getMessage(), e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot set up TLS: " + e.getMessage(), e);
        }
    }

    /** Context that trusts only the CA certificates in the given PEM (or PKCS#12) file. No client certificate. */
    public static SSLContext trusting(Path trustStore, char[] password) {
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, trustManagers(trustStore, password), null);
            return ctx;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot set up TLS: " + e.getMessage(), e);
        }
    }

    /** HTTP/1.1 client with a 5 s connect timeout and the given TLS context (null: JVM default). */
    public static HttpClient httpClient(SSLContext ssl) {
        HttpClient.Builder b = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5));
        if (ssl != null) b.sslContext(ssl);
        return b.build();
    }

    /** SHA-256 of a certificate's DER encoding, lowercase hex: the pin stored as certSha256 in banks.json. */
    public static String certSha256(X509Certificate cert) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Reads the first certificate of a PEM or DER file. */
    public static X509Certificate readCertificate(Path file) {
        try (InputStream in = Files.newInputStream(file)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read certificate " + file + ": " + e.getMessage(), e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Not a certificate: " + file, e);
        }
    }

    /** True for http(s) URLs whose host is this machine (localhost, 127.0.0.0/8, ::1). */
    public static boolean isLoopback(URI uri) {
        String h = uri.getHost();
        if (h == null) return false;
        h = h.toLowerCase(java.util.Locale.ROOT);
        return h.equals("localhost") || h.startsWith("127.") || h.equals("[::1]") || h.equals("::1");
    }

    private static javax.net.ssl.TrustManager[] trustManagers(Path trustStore, char[] password) {
        try {
            KeyStore ts;
            String name = trustStore.getFileName().toString().toLowerCase(java.util.Locale.ROOT);
            if (name.endsWith(".p12") || name.endsWith(".pfx") || name.endsWith(".jks")) {
                ts = KeyStore.getInstance(name.endsWith(".jks") ? "JKS" : "PKCS12");
                try (InputStream in = Files.newInputStream(trustStore)) {
                    ts.load(in, password);
                }
            } else {
                ts = KeyStore.getInstance(KeyStore.getDefaultType());
                ts.load(null, null);
                Collection<? extends Certificate> certs;
                try (InputStream in = Files.newInputStream(trustStore)) {
                    certs = CertificateFactory.getInstance("X.509").generateCertificates(in);
                }
                if (certs.isEmpty()) throw new IllegalStateException("No certificates in " + trustStore);
                int i = 0;
                for (Certificate c : certs) ts.setCertificateEntry("ca" + i++, c);
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ts);
            return tmf.getTrustManagers();
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read trust store " + trustStore + ": " + e.getMessage(), e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot load trust store " + trustStore + ": " + e.getMessage(), e);
        }
    }
}
