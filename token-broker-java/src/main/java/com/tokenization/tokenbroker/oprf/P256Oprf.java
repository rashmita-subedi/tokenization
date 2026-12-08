package com.tokenization.tokenbroker.oprf;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.util.BigIntegers;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * RFC 9497 OPRF, mode 0 ("OPRF", no proof), suite P256-SHA256, with hash-to-curve from RFC 9380
 * (P256_XMD:SHA-256_SSWU_RO_). Used by both the broker (evaluate) and the bank side (blind, finalize).
 *
 * <p>The wire format is the one {@code @cloudflare/voprf-ts} uses, so Java and Node clients and brokers are
 * interchangeable and an existing key gives the same match tokens:
 * <ul>
 *   <li>evaluation request: u16 count (=1) || 33-byte compressed point (35 bytes)</li>
 *   <li>evaluation: u16 count (=1) || 33-byte compressed point || mode byte 0x00 (36 bytes)</li>
 *   <li>private key: 32-byte big-endian scalar</li>
 * </ul>
 * Checked against the RFC 9380 and RFC 9497 test vectors in the tests.
 */
public final class P256Oprf {

    public static final int ELEMENT_BYTES = 33;
    public static final int SCALAR_BYTES = 32;
    public static final int EVALUATION_REQUEST_BYTES = 2 + ELEMENT_BYTES;
    public static final int EVALUATION_BYTES = 2 + ELEMENT_BYTES + 1;
    static final byte MODE_OPRF = 0x00;

    static final X9ECParameters PARAMS = CustomNamedCurves.getByName("secp256r1");
    static final ECCurve CURVE = PARAMS.getCurve();
    static final BigInteger N = PARAMS.getN();
    private static final BigInteger P = CURVE.getField().getCharacteristic();
    private static final BigInteger A = CURVE.getA().toBigInteger();
    private static final BigInteger B = CURVE.getB().toBigInteger();
    private static final BigInteger Z = P.subtract(BigInteger.TEN);                       // SSWU Z = -10 for P-256
    private static final BigInteger SQRT_EXP = P.add(BigInteger.ONE).shiftRight(2);       // p = 3 mod 4
    private static final BigInteger SQUARE_EXP = P.subtract(BigInteger.ONE).shiftRight(1);
    private static final int FIELD_L = 48;                                                // ceil((ceil(log2 p) + 128) / 8)

    private static final byte[] CONTEXT = concat(ascii("OPRFV1-"), new byte[]{MODE_OPRF}, ascii("-P256-SHA256"));
    static final byte[] HASH_TO_GROUP_DST = concat(ascii("HashToGroup-"), CONTEXT);
    private static final byte[] FINALIZE = ascii("Finalize");

    static final SecureRandom RANDOM = new SecureRandom();

    private P256Oprf() { }

    // ---------------------------------------------------------------- keys

    /** A fresh random private key (32 bytes, 1 <= k < n). */
    public static byte[] generatePrivateKey() {
        return BigIntegers.asUnsignedByteArray(SCALAR_BYTES, BigIntegers.createRandomInRange(BigInteger.ONE, N.subtract(BigInteger.ONE), RANDOM));
    }

    /** True when the bytes are a valid serialized P-256 scalar for this suite (exactly 32 bytes, 1 <= k < n). */
    public static boolean isValidPrivateKey(byte[] key) {
        if (key == null || key.length != SCALAR_BYTES) return false;
        BigInteger k = new BigInteger(1, key);
        return k.signum() > 0 && k.compareTo(N) < 0;
    }

    /**
     * Public fingerprint of a private key: SHA-256 over a label and the compressed public key k*G, in hex.
     * Safe to store and log (it reveals nothing about k); used to detect that a different key was loaded.
     */
    public static String fingerprint(byte[] privateKey) {
        if (!isValidPrivateKey(privateKey)) throw new IllegalArgumentException("Not a valid P-256 private key.");
        return fingerprint(new BigInteger(1, privateKey));
    }

    private static String fingerprint(BigInteger k) {
        return fingerprintOfPublicKey(PARAMS.getG().multiply(k).normalize().getEncoded(true));
    }

    /**
     * The same fingerprint computed from a public key (compressed k*G). With threshold keys the registry only knows the
     * group public key, and gets the same fingerprint as a broker holding the whole k, so an existing registry carries over.
     */
    public static String fingerprintOfPublicKey(byte[] compressedPublicKey) {
        return java.util.HexFormat.of().formatHex(sha256(concat(ascii("token-broker oprf key fingerprint v1|"), compressedPublicKey)));
    }

    /** Compressed public key k*G (33 bytes) of a private key. */
    public static byte[] publicKey(byte[] privateKey) {
        if (!isValidPrivateKey(privateKey)) throw new IllegalArgumentException("Not a valid P-256 private key.");
        return PARAMS.getG().multiply(new BigInteger(1, privateKey)).normalize().getEncoded(true);
    }

    // ---------------------------------------------------------------- broker side

    /** Holds the secret key and evaluates blinded elements. Never sees an input. */
    public static final class Server {
        private final BigInteger key;

        public Server(byte[] privateKey) {
            if (!isValidPrivateKey(privateKey)) throw new IllegalArgumentException("Not a valid P-256 private key.");
            this.key = new BigInteger(1, privateKey);
        }

        /** See {@link P256Oprf#fingerprint(byte[])}. */
        public String fingerprint() {
            return P256Oprf.fingerprint(key);
        }

        /**
         * BlindEvaluate on a serialized evaluation request; returns the serialized evaluation.
         * @throws IllegalArgumentException when the request is not exactly one valid, non-identity curve point
         */
        public byte[] blindEvaluate(byte[] request) {
            ECPoint blinded = decodeList(request, EVALUATION_REQUEST_BYTES);
            ECPoint evaluated = blinded.multiply(key).normalize();
            byte[] out = new byte[EVALUATION_BYTES];
            writeList(out, evaluated);
            out[EVALUATION_BYTES - 1] = MODE_OPRF;
            return out;
        }

        /** Compressed public key of this key (for a key share: its public share). */
        public byte[] publicKey() {
            return PARAMS.getG().multiply(key).normalize().getEncoded(true);
        }

        /** Proof that {@code evaluation} was computed from {@code request} with this key; see {@link ThresholdOprf#prove}. */
        public byte[] prove(byte[] request, byte[] evaluation) {
            return ThresholdOprf.prove(key, request, evaluation);
        }
    }

    // ---------------------------------------------------------------- bank side

    /** Result of {@link #blind}: keep it to finalize, send only {@link #request()} to the broker. */
    public record Blinded(byte[] input, BigInteger blind, byte[] request) { }

    public static Blinded blind(byte[] input) {
        return blind(input, BigIntegers.createRandomInRange(BigInteger.ONE, N.subtract(BigInteger.ONE), RANDOM));
    }

    /** Deterministic blind, for test vectors. */
    static Blinded blind(byte[] input, BigInteger blind) {
        ECPoint element = hashToCurve(input, HASH_TO_GROUP_DST);
        if (element.isInfinity()) throw new IllegalArgumentException("InvalidInputError");
        byte[] request = new byte[EVALUATION_REQUEST_BYTES];
        writeList(request, element.multiply(blind).normalize());
        return new Blinded(input.clone(), blind, request);
    }

    /**
     * Unblinds the broker's evaluation and returns the 32-byte OPRF output.
     * @throws IllegalArgumentException when the evaluation is malformed
     */
    public static byte[] finalize(Blinded blinded, byte[] evaluation) {
        if (evaluation == null || evaluation.length != EVALUATION_BYTES || evaluation[EVALUATION_BYTES - 1] != MODE_OPRF) {
            throw new IllegalArgumentException("Malformed OPRF evaluation.");
        }
        ECPoint evaluated = decodeList(Arrays.copyOf(evaluation, EVALUATION_REQUEST_BYTES), EVALUATION_REQUEST_BYTES);
        byte[] unblinded = evaluated.multiply(blinded.blind().modInverse(N)).normalize().getEncoded(true);
        ByteArrayOutputStream h = new ByteArrayOutputStream();
        writeU16Prefixed(h, blinded.input());
        writeU16Prefixed(h, unblinded);
        h.writeBytes(FINALIZE);
        return sha256(h.toByteArray());
    }

    // ---------------------------------------------------------------- RFC 9380 hash_to_curve, P256_XMD:SHA-256_SSWU_RO_

    static ECPoint hashToCurve(byte[] msg, byte[] dst) {
        byte[] uniform = expandMessageXmd(msg, dst, 2 * FIELD_L);
        BigInteger u0 = new BigInteger(1, Arrays.copyOfRange(uniform, 0, FIELD_L)).mod(P);
        BigInteger u1 = new BigInteger(1, Arrays.copyOfRange(uniform, FIELD_L, 2 * FIELD_L)).mod(P);
        return mapToCurve(u0).add(mapToCurve(u1)).normalize();   // cofactor is 1
    }

    static byte[] expandMessageXmd(byte[] msg, byte[] dst, int lenInBytes) {
        if (dst.length > 255) throw new IllegalArgumentException("DST too long");
        int ell = (lenInBytes + 31) / 32;
        if (ell > 255) throw new IllegalArgumentException("requested length too long");
        byte[] dstPrime = concat(dst, new byte[]{(byte) dst.length});
        byte[] b0 = sha256(concat(new byte[64], msg, new byte[]{(byte) (lenInBytes >>> 8), (byte) lenInBytes}, new byte[]{0}, dstPrime));
        byte[] out = new byte[ell * 32];
        byte[] bi = sha256(concat(b0, new byte[]{1}, dstPrime));
        System.arraycopy(bi, 0, out, 0, 32);
        for (int i = 2; i <= ell; i++) {
            byte[] x = new byte[32];
            for (int j = 0; j < 32; j++) x[j] = (byte) (b0[j] ^ bi[j]);
            bi = sha256(concat(x, new byte[]{(byte) i}, dstPrime));
            System.arraycopy(bi, 0, out, (i - 1) * 32, 32);
        }
        return Arrays.copyOf(out, lenInBytes);
    }

    /** Simplified SWU (RFC 9380 section 6.6.2, straight-line version). */
    private static ECPoint mapToCurve(BigInteger u) {
        BigInteger u2 = u.multiply(u).mod(P);
        BigInteger tv1 = Z.multiply(Z).multiply(u2).multiply(u2).add(Z.multiply(u2)).mod(P);
        tv1 = tv1.signum() == 0 ? BigInteger.ZERO : tv1.modInverse(P);
        BigInteger x1 = tv1.signum() == 0
                ? B.multiply(Z.multiply(A).modInverse(P)).mod(P)
                : P.subtract(B).multiply(A.modInverse(P)).multiply(BigInteger.ONE.add(tv1)).mod(P);
        BigInteger gx1 = curveRhs(x1);
        BigInteger x, y;
        if (isSquare(gx1)) {
            x = x1;
            y = gx1.modPow(SQRT_EXP, P);
        } else {
            x = Z.multiply(u2).multiply(x1).mod(P);
            y = curveRhs(x).modPow(SQRT_EXP, P);
        }
        if (u.testBit(0) != y.testBit(0)) y = P.subtract(y).mod(P);
        return CURVE.createPoint(x, y);
    }

    private static BigInteger curveRhs(BigInteger x) {
        return x.multiply(x).multiply(x).add(A.multiply(x)).add(B).mod(P);
    }

    private static boolean isSquare(BigInteger v) {
        BigInteger l = v.modPow(SQUARE_EXP, P);
        return l.signum() == 0 || l.equals(BigInteger.ONE);
    }

    // ---------------------------------------------------------------- encoding

    static ECPoint decodeList(byte[] bytes, int expectedLength) {
        if (bytes == null || bytes.length != expectedLength || bytes[0] != 0 || bytes[1] != 1) {
            throw new IllegalArgumentException("Expected exactly one element.");
        }
        ECPoint point;
        try {
            point = CURVE.decodePoint(Arrays.copyOfRange(bytes, 2, 2 + ELEMENT_BYTES));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Not a valid curve point.", e);
        }
        if (point.isInfinity() || !point.isValid()) throw new IllegalArgumentException("Not a valid curve point.");
        return point;
    }

    static void writeList(byte[] out, ECPoint point) {
        out[0] = 0;
        out[1] = 1;
        System.arraycopy(point.getEncoded(true), 0, out, 2, ELEMENT_BYTES);
    }

    private static void writeU16Prefixed(ByteArrayOutputStream out, byte[] data) {
        out.write(data.length >>> 8);
        out.write(data.length);
        out.writeBytes(data);
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) out.writeBytes(p);
        return out.toByteArray();
    }
}
