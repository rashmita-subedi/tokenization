package com.tokenization.tokenbroker.oprf;

import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.util.BigIntegers;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Threshold version of {@link P256Oprf}: the OPRF key k is split into n Shamir shares so that any t of them give the
 * same result as k, while k itself is never needed again (and fewer than t shares reveal nothing about it).
 *
 * <pre>
 *   split:    k  →  shares k_i = f(i), i = 1..n, for a random polynomial f of degree t-1 with f(0) = k
 *   evaluate: share service i answers  Z_i = k_i·B   for a blinded point B, with a proof (below)
 *   combine:  Σ λ_i·Z_i = k·B  over any t shares   (λ_i = Lagrange coefficients at x = 0)
 * </pre>
 * The combined evaluation has exactly the format of a single-key evaluation, so {@link P256Oprf#finalize} and every
 * match token stay the same: splitting an existing key changes no token.
 *
 * <p><b>Proof.</b> Each share service proves that it used the share behind its published public share Y_i = k_i·G
 * (a Chaum-Pedersen DLEQ proof: log_G(Y_i) = log_B(Z_i)), so a faulty or dishonest bank cannot silently change a
 * customer's match token. It is deliberately not RFC 9497's VOPRF mode: that mode changes the hash-to-curve context
 * and so every match token.
 */
public final class ThresholdOprf {

    /** Proof bytes: challenge c (32) || response s (32). */
    public static final int PROOF_BYTES = 64;
    /** Share indices are 1..MAX_SHARES. */
    public static final int MAX_SHARES = 255;
    private static final byte[] DLEQ_DST = P256Oprf.ascii("token-broker threshold OPRF DLEQ v1");
    private static final BigInteger N = P256Oprf.N;

    private ThresholdOprf() { }

    /** One share of the key: its index (x = 1..n) and secret scalar (32 bytes). */
    public record Share(int index, byte[] secret) {
        /** Y_i = k_i·G, compressed (33 bytes): safe to publish. */
        public byte[] publicShare() {
            return P256Oprf.publicKey(secret);
        }
    }

    // ---------------------------------------------------------------- key splitting

    /**
     * Splits a key into {@code count} shares, any {@code threshold} of which reproduce it.
     * @throws IllegalArgumentException for an invalid key or 2 &lt;= threshold &lt;= count &lt;= 255 not holding
     */
    public static List<Share> split(byte[] privateKey, int threshold, int count) {
        if (!P256Oprf.isValidPrivateKey(privateKey)) throw new IllegalArgumentException("Not a valid P-256 private key.");
        if (threshold < 2 || count < threshold || count > MAX_SHARES) {
            throw new IllegalArgumentException("Need 2 <= threshold <= shares <= " + MAX_SHARES + " (got " + threshold + " of " + count + ").");
        }
        while (true) {
            BigInteger[] coefficients = new BigInteger[threshold];
            coefficients[0] = new BigInteger(1, privateKey);
            for (int j = 1; j < threshold; j++) coefficients[j] = randomScalar();
            List<Share> shares = new ArrayList<>();
            boolean zero = false;
            for (int i = 1; i <= count; i++) {
                BigInteger x = BigInteger.valueOf(i), y = BigInteger.ZERO;
                for (int j = threshold - 1; j >= 0; j--) y = y.multiply(x).add(coefficients[j]).mod(N);   // Horner
                if (y.signum() == 0) zero = true;                                                        // probability ~2^-256
                shares.add(new Share(i, BigIntegers.asUnsignedByteArray(P256Oprf.SCALAR_BYTES, y)));
            }
            Arrays.fill(coefficients, BigInteger.ZERO);
            if (!zero) return shares;
        }
    }

    /** Recombines t shares into the key. Only for tests and recovery drills: in operation k is never rebuilt. */
    public static byte[] recombineKey(Collection<Share> shares) {
        List<Integer> set = shares.stream().map(Share::index).toList();
        BigInteger k = BigInteger.ZERO;
        for (Share s : shares) k = k.add(lagrangeAt(s.index(), set, 0).multiply(new BigInteger(1, s.secret()))).mod(N);
        return BigIntegers.asUnsignedByteArray(P256Oprf.SCALAR_BYTES, k);
    }

    // ---------------------------------------------------------------- combining

    /**
     * Combines partial evaluations (share index → evaluation from that share service) into the evaluation k·B, in the
     * single-key format accepted by {@link P256Oprf#finalize}. Give exactly the threshold number of partials.
     * @throws IllegalArgumentException for a malformed partial or an invalid index
     */
    public static byte[] combine(Map<Integer, byte[]> partials) {
        if (partials == null || partials.isEmpty()) throw new IllegalArgumentException("No partial evaluations.");
        Map<Integer, byte[]> sorted = new TreeMap<>(partials);
        checkIndices(sorted.keySet());
        ECPoint sum = P256Oprf.CURVE.getInfinity();
        for (Map.Entry<Integer, byte[]> e : sorted.entrySet()) {
            sum = sum.add(decodeEvaluation(e.getValue()).multiply(lagrangeAt(e.getKey(), sorted.keySet(), 0)));
        }
        sum = sum.normalize();
        if (sum.isInfinity()) throw new IllegalArgumentException("Combined evaluation is the identity.");
        byte[] out = new byte[P256Oprf.EVALUATION_BYTES];
        P256Oprf.writeList(out, sum);
        out[P256Oprf.EVALUATION_BYTES - 1] = P256Oprf.MODE_OPRF;
        return out;
    }

    /** Group public key k·G from t public shares (index → compressed Y_i). */
    public static byte[] combinePublicShares(Map<Integer, byte[]> publicShares) {
        Map<Integer, byte[]> sorted = new TreeMap<>(publicShares);
        checkIndices(sorted.keySet());
        return interpolate(sorted, 0).getEncoded(true);
    }

    /**
     * True when the public shares all lie on one polynomial of degree threshold-1 whose value at 0 is the group public
     * key: then any threshold of the shares give the same result, and that result is the group key's OPRF.
     */
    public static boolean consistent(int threshold, Map<Integer, byte[]> publicShares, byte[] groupPublicKey) {
        try {
            if (threshold < 2 || publicShares.size() < threshold) return false;
            Map<Integer, byte[]> sorted = new TreeMap<>(publicShares);
            checkIndices(sorted.keySet());
            Map<Integer, byte[]> base = new TreeMap<>();
            sorted.entrySet().stream().limit(threshold).forEach(e -> base.put(e.getKey(), e.getValue()));
            if (!interpolate(base, 0).equals(decodePoint(groupPublicKey))) return false;
            for (Map.Entry<Integer, byte[]> e : sorted.entrySet()) {
                if (!base.containsKey(e.getKey()) && !interpolate(base, e.getKey()).equals(decodePoint(e.getValue()))) return false;
            }
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    // ---------------------------------------------------------------- proof (Chaum-Pedersen DLEQ)

    /** Proves log_G(k·G) = log_B(Z) for the request point B and evaluation Z = k·B. */
    static byte[] prove(BigInteger k, byte[] request, byte[] evaluation) {
        ECPoint g = P256Oprf.PARAMS.getG();
        ECPoint b = P256Oprf.decodeList(request, P256Oprf.EVALUATION_REQUEST_BYTES);
        ECPoint z = decodeEvaluation(evaluation);
        ECPoint y = g.multiply(k).normalize();
        BigInteger r = randomScalar();
        BigInteger c = challenge(y, b, z, g.multiply(r), b.multiply(r));
        BigInteger s = r.subtract(c.multiply(k)).mod(N);
        byte[] out = new byte[PROOF_BYTES];
        System.arraycopy(BigIntegers.asUnsignedByteArray(32, c), 0, out, 0, 32);
        System.arraycopy(BigIntegers.asUnsignedByteArray(32, s), 0, out, 32, 32);
        return out;
    }

    /**
     * Checks that {@code evaluation} = k_i·B for the request's B, where k_i is the secret behind {@code publicShare}.
     * Never throws: anything malformed is simply not valid.
     */
    public static boolean verify(byte[] publicShare, byte[] request, byte[] evaluation, byte[] proof) {
        try {
            if (proof == null || proof.length != PROOF_BYTES) return false;
            BigInteger c = new BigInteger(1, Arrays.copyOfRange(proof, 0, 32));
            BigInteger s = new BigInteger(1, Arrays.copyOfRange(proof, 32, 64));
            if (c.compareTo(N) >= 0 || s.compareTo(N) >= 0) return false;
            ECPoint g = P256Oprf.PARAMS.getG();
            ECPoint y = decodePoint(publicShare);
            ECPoint b = P256Oprf.decodeList(request, P256Oprf.EVALUATION_REQUEST_BYTES);
            ECPoint z = decodeEvaluation(evaluation);
            ECPoint a1 = g.multiply(s).add(y.multiply(c));
            ECPoint a2 = b.multiply(s).add(z.multiply(c));
            return challenge(y, b, z, a1, a2).equals(c);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static BigInteger challenge(ECPoint y, ECPoint b, ECPoint z, ECPoint a1, ECPoint a2) {
        byte[] msg = P256Oprf.concat(enc(y), enc(b), enc(z), enc(a1), enc(a2));
        return new BigInteger(1, P256Oprf.expandMessageXmd(msg, DLEQ_DST, 48)).mod(N);
    }

    private static byte[] enc(ECPoint p) {
        return p.normalize().getEncoded(true);   // the identity encodes as one 0x00 byte: still unambiguous
    }

    // ---------------------------------------------------------------- helpers

    /** Lagrange basis polynomial for index i over the given indices, evaluated at x. */
    static BigInteger lagrangeAt(int i, Collection<Integer> indices, int x) {
        BigInteger num = BigInteger.ONE, den = BigInteger.ONE, bx = BigInteger.valueOf(x), bi = BigInteger.valueOf(i);
        for (int m : indices) {
            if (m == i) continue;
            BigInteger bm = BigInteger.valueOf(m);
            num = num.multiply(bx.subtract(bm)).mod(N);
            den = den.multiply(bi.subtract(bm)).mod(N);
        }
        return num.multiply(den.modInverse(N)).mod(N);
    }

    private static ECPoint interpolate(Map<Integer, byte[]> points, int x) {
        ECPoint sum = P256Oprf.CURVE.getInfinity();
        for (Map.Entry<Integer, byte[]> e : points.entrySet()) {
            sum = sum.add(decodePoint(e.getValue()).multiply(lagrangeAt(e.getKey(), points.keySet(), x)));
        }
        return sum.normalize();
    }

    private static void checkIndices(Collection<Integer> indices) {
        for (int i : indices) {
            if (i < 1 || i > MAX_SHARES) throw new IllegalArgumentException("Share index " + i + " is outside 1.." + MAX_SHARES + ".");
        }
    }

    private static ECPoint decodeEvaluation(byte[] evaluation) {
        if (evaluation == null || evaluation.length != P256Oprf.EVALUATION_BYTES || evaluation[P256Oprf.EVALUATION_BYTES - 1] != P256Oprf.MODE_OPRF) {
            throw new IllegalArgumentException("Malformed OPRF evaluation.");
        }
        return P256Oprf.decodeList(Arrays.copyOf(evaluation, P256Oprf.EVALUATION_REQUEST_BYTES), P256Oprf.EVALUATION_REQUEST_BYTES);
    }

    private static ECPoint decodePoint(byte[] compressed) {
        if (compressed == null || compressed.length != P256Oprf.ELEMENT_BYTES) throw new IllegalArgumentException("Not a compressed point.");
        ECPoint p;
        try {
            p = P256Oprf.CURVE.decodePoint(compressed).normalize();
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Not a valid curve point.", e);
        }
        if (p.isInfinity() || !p.isValid()) throw new IllegalArgumentException("Not a valid curve point.");
        return p;
    }

    private static BigInteger randomScalar() {
        return BigIntegers.createRandomInRange(BigInteger.ONE, N.subtract(BigInteger.ONE), P256Oprf.RANDOM);
    }
}
