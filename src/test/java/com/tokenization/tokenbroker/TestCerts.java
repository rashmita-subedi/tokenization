package com.tokenization.tokenbroker;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** Self-signed test certificates made with the JDK's keytool (no extra dependency). Password everywhere: "changeit". */
public final class TestCerts {

    public static final String PASSWORD = "changeit";

    private TestCerts() { }

    /** Creates dir/name.p12 holding a self-signed EC P-256 key and certificate valid for localhost and 127.0.0.1. */
    public static Path keyStore(Path dir, String name) {
        Path p12 = dir.resolve(name + ".p12");
        Path home = Path.of(System.getProperty("java.home"), "bin");
        Path keytool = Files.exists(home.resolve("keytool.exe")) ? home.resolve("keytool.exe") : home.resolve("keytool");
        List<String> cmd = List.of(keytool.toString(), "-genkeypair", "-alias", name, "-keyalg", "EC", "-groupname", "secp256r1",
                "-dname", "CN=" + name, "-ext", "SAN=dns:localhost,ip:127.0.0.1", "-validity", "2",
                "-keystore", p12.toString(), "-storetype", "PKCS12", "-storepass", PASSWORD, "-keypass", PASSWORD);
        try {
            Process proc = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            String out = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (proc.waitFor() != 0) throw new IllegalStateException("keytool failed: " + out);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
        return p12;
    }

    public static X509Certificate certificate(Path p12) {
        try (InputStream in = Files.newInputStream(p12)) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(in, PASSWORD.toCharArray());
            return (X509Certificate) ks.getCertificate(ks.aliases().nextElement());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** A PKCS#12 trust store holding the certificates of the given key stores. */
    public static Path trustStore(Path file, Path... keyStores) {
        try {
            KeyStore ts = KeyStore.getInstance("PKCS12");
            ts.load(null, null);
            for (Path ks : keyStores) ts.setCertificateEntry(ks.getFileName().toString(), certificate(ks));
            try (OutputStream out = Files.newOutputStream(file)) {
                ts.store(out, PASSWORD.toCharArray());
            }
            return file;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** The certificates of the given key stores as one PEM file. */
    public static Path pem(Path file, Path... keyStores) {
        List<String> blocks = new ArrayList<>();
        try {
            for (Path ks : keyStores) {
                blocks.add("-----BEGIN CERTIFICATE-----\n"
                        + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(certificate(ks).getEncoded())
                        + "\n-----END CERTIFICATE-----\n");
            }
            Files.writeString(file, String.join("", blocks));
            return file;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
