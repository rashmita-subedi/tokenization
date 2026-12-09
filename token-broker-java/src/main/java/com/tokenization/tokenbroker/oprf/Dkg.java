package com.tokenization.tokenbroker.oprf;

import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.util.BigIntegers;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Distributed key generation for the threshold OPRF key, after Gennaro, Jarecki, Krawczyk and Rabin, "Secure Distributed
 * Key Generation for Discrete-Log Based Cryptosystems" (EUROCRYPT 1999, J. Cryptology 2007). Every bank deals a random
 * polynomial; the OPRF key is k = Σ_j a_j0, which nobody ever computes, and bank i's share is k_i = Σ_j f_j(i).
 *
 * <pre>
 *   round 1  bank j: random f_j(z) = Σ a_jk z^k and f'_j(z) = Σ b_jk z^k of degree t-1;
 *            publishes Pedersen commitments C_jk = a_jk·G + b_jk·H (hiding: they reveal nothing about a_j0);
 *            sends (f_j(i), f'_j(i)) to each bank i, encrypted to i.
 *   round 2  bank i checks f_j(i)·G + f'_j(i)·H = Σ_k C_jk·i^k for every j (else complains);
 *            publishes Feldman values A_jk = a_jk·G.
 *   round 3  bank i checks f_j(i)·G = Σ_k A_jk·i^k for every j (else complains); its share is k_i = Σ_j f_j(i).
 *   public   group key k·G = Σ_j A_j0, public share Y_i = Σ_j Σ_k A_jk·i^k: the same shares.json as split-key writes.
 * </pre>
 * H is a hash-to-curve output, so nobody knows log_G(H) and the Pedersen commitments are binding.
 *
 * <p>This class is the math and the transport crypto (ECDH + AES-256-GCM for the private shares, Schnorr signatures for
 * the round messages). The ceremony itself (files, rounds, complaints) is {@code tools.DkgCommand}.
 */
public final class Dkg {

    public static final int SCALAR_BYTES = 32;
    private static final BigInteger N = P256Oprf.N;
    static final ECPoint G = P256Oprf.PARAMS.getG();
    /** Second Pedersen generator. A hash-to-curve output: its discrete log to G is unknown to everyone. */
    static final ECPoint H = P256Oprf.hashToCurve(P256Oprf.ascii("Pedersen generator H"),
            P256Oprf.ascii("token-broker DKG pedersen H v1")).normalize();
    private static final byte[] SIG_DST = P256Oprf.ascii("token-broker DKG schnorr v1");
    private static final byte[] KDF_SALT = P256Oprf.sha256(P256Oprf.ascii("token-broker DKG transport v1"));

    private Dkg() { }

    // ---------------------------------------------------------------- dealing (round 1 and 2 values of one bank)

    /** One bank's secret polynomials f (coefficients a) and f' (coefficients b), both of degree threshold-1. */
    public record Dealing(BigInteger[] a, BigInteger[] b) {
        public BigInteger share(int index) { return eval(a, index); }
        public BigInteger blinding(int index) { return eval(b, index); }

        /** Pedersen commitments C_k = a_k·G + b_k·H (round 1, public). */
        public List<byte[]> pedersen() {
            List<byte[]> out = new ArrayList<>();
            for (int k = 0; k < a.length; k++) out.add(enc(G.multiply(a[k]).add(H.multiply(b[k]))));
            return out;
        }

        /** Feldman values A_k = a_k·G (round 2, public). */
        public List<byte[]> feldman() {
            List<byte[]> out = new ArrayList<>();
            for (BigInteger ak : a) out.add(enc(G.multiply(ak)));
            return out;
        }

        public void destroy() {
            Arrays.fill(a, BigInteger.ZERO);
            Arrays.fill(b, BigInteger.ZERO);
        }
    }

    public static Dealing deal(int threshold) {
        if (threshold < 2 || threshold > ThresholdOprf.MAX_SHARES) throw new IllegalArgumentException("threshold must be 2.." + ThresholdOprf.MAX_SHARES);
        BigInteger[] a = new BigInteger[threshold], b = new BigInteger[threshold];
        for (int k = 0; k < threshold; k++) {
            a[k] = randomScalar();
            b[k] = randomScalar();
        }
        return new Dealing(a, b);
    }

    /** f_j(i)·G + f'_j(i)·H == Σ_k C_jk·i^k : the share fits the dealer's round-1 commitments. Never throws. */
    public static boolean verifyPedersen(List<byte[]> commitments, int index, BigInteger share, BigInteger blinding) {
        try {
            if (!isScalar(share) || !isScalar(blinding)) return false;
            return G.multiply(share).add(H.multiply(blinding)).normalize().equals(evalPoints(commitments, index));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** f_j(i)·G == Σ_k A_jk·i^k : the share fits the dealer's round-2 Feldman values. Never throws. */
    public static boolean verifyFeldman(List<byte[]> feldman, int index, BigInteger share) {
        try {
            if (!isScalar(share)) return false;
            return G.multiply(share).normalize().equals(evalPoints(feldman, index));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Public share Y_i = Σ_j Σ_k A_jk·i^k over every qualified dealer's Feldman values (compressed). */
    public static byte[] publicShare(List<List<byte[]>> feldmanOfAll, int index) {
        ECPoint sum = P256Oprf.CURVE.getInfinity();
        for (List<byte[]> f : feldmanOfAll) sum = sum.add(evalPoints(f, index));
        return encNonIdentity(sum);
    }

    /** Group public key k·G = Σ_j A_j0 (compressed). k itself is never computed. */
    public static byte[] groupKey(List<List<byte[]>> feldmanOfAll) {
        ECPoint sum = P256Oprf.CURVE.getInfinity();
        for (List<byte[]> f : feldmanOfAll) sum = sum.add(point(f.get(0)));
        return encNonIdentity(sum);
    }

    /** Bank i's key share k_i = Σ_j f_j(i) mod n, as 32 bytes: the value its share service loads. */
    public static byte[] combineShares(List<BigInteger> received) {
        BigInteger x = BigInteger.ZERO;
        for (BigInteger s : received) x = x.add(s).mod(N);
        if (x.signum() == 0) throw new IllegalStateException("The combined share is zero (probability 2^-256): run a new ceremony.");
        return BigIntegers.asUnsignedByteArray(SCALAR_BYTES, x);
    }

    // ---------------------------------------------------------------- transport: ECDH + AES-256-GCM

    /** Encrypts to the recipient's transport key. The context (session, sender, recipient) is authenticated. */
    public static byte[] seal(byte[] myPrivate, byte[] theirPublic, byte[] context, byte[] plaintext) {
        try {
            byte[] nonce = new byte[12];
            P256Oprf.RANDOM.nextBytes(nonce);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(sharedKey(myPrivate, theirPublic, context), "AES"), new GCMParameterSpec(128, nonce));
            c.updateAAD(context);
            return P256Oprf.concat(nonce, c.doFinal(plaintext));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot encrypt: " + e.getMessage(), e);
        }
    }

    /** @throws IllegalArgumentException when the message was not sealed for this key and context, or was changed */
    public static byte[] open(byte[] myPrivate, byte[] theirPublic, byte[] context, byte[] sealed) {
        if (sealed == null || sealed.length < 12 + 16) throw new IllegalArgumentException("Sealed share is too short.");
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(sharedKey(myPrivate, theirPublic, context), "AES"),
                    new GCMParameterSpec(128, Arrays.copyOf(sealed, 12)));
            c.updateAAD(context);
            return c.doFinal(sealed, 12, sealed.length - 12);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("The sealed share does not decrypt (wrong key, or it was changed).", e);
        }
    }

    /** ECDH x-coordinate, then HKDF-SHA256 (extract with a fixed salt, one expand block bound to the context). */
    private static byte[] sharedKey(byte[] myPrivate, byte[] theirPublic, byte[] context) throws GeneralSecurityException {
        ECPoint shared = point(theirPublic).multiply(scalar(myPrivate)).normalize();
        if (shared.isInfinity()) throw new IllegalArgumentException("Degenerate transport key.");
        byte[] ikm = shared.getAffineXCoord().getEncoded();
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(KDF_SALT, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        mac.update(context);
        mac.update((byte) 1);
        return mac.doFinal();
    }

    // ---------------------------------------------------------------- Schnorr signatures on round messages

    /** 64 bytes: c || s, with R = r·G, c = H(R, Y, msg), s = r + c·x. */
    public static byte[] sign(byte[] privateKey, byte[] message) {
        BigInteger x = scalar(privateKey);
        ECPoint y = G.multiply(x).normalize();
        BigInteger r = randomScalar();
        BigInteger c = sigChallenge(G.multiply(r), y, message);
        BigInteger s = r.add(c.multiply(x)).mod(N);
        return P256Oprf.concat(BigIntegers.asUnsignedByteArray(32, c), BigIntegers.asUnsignedByteArray(32, s));
    }

    /** Never throws: anything malformed is simply not valid. */
    public static boolean verifySignature(byte[] publicKey, byte[] message, byte[] signature) {
        try {
            if (signature == null || signature.length != 64) return false;
            BigInteger c = new BigInteger(1, Arrays.copyOfRange(signature, 0, 32));
            BigInteger s = new BigInteger(1, Arrays.copyOfRange(signature, 32, 64));
            if (c.compareTo(N) >= 0 || s.compareTo(N) >= 0) return false;
            ECPoint y = point(publicKey);
            ECPoint r = G.multiply(s).subtract(y.multiply(c));
            return sigChallenge(r, y, message).equals(c);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static BigInteger sigChallenge(ECPoint r, ECPoint y, byte[] message) {
        return new BigInteger(1, P256Oprf.expandMessageXmd(P256Oprf.concat(enc(r), enc(y), P256Oprf.sha256(message)), SIG_DST, 48)).mod(N);
    }

    // ---------------------------------------------------------------- helpers

    /** A new random private key (scalar in 1..n-1), 32 bytes. */
    public static byte[] newPrivateKey() {
        return BigIntegers.asUnsignedByteArray(SCALAR_BYTES, randomScalar());
    }

    public static byte[] publicKey(byte[] privateKey) {
        return enc(G.multiply(scalar(privateKey)));
    }

    /** Two scalars as 64 bytes (a share and its Pedersen blinding value). */
    public static byte[] encodePair(BigInteger s, BigInteger t) {
        return P256Oprf.concat(BigIntegers.asUnsignedByteArray(32, s), BigIntegers.asUnsignedByteArray(32, t));
    }

    public static BigInteger[] decodePair(byte[] pair) {
        if (pair == null || pair.length != 64) throw new IllegalArgumentException("A share must be 64 bytes.");
        return new BigInteger[]{new BigInteger(1, Arrays.copyOf(pair, 32)), new BigInteger(1, Arrays.copyOfRange(pair, 32, 64))};
    }

    public static boolean isValidPoint(byte[] compressed) {
        try {
            point(compressed);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static ECPoint evalPoints(List<byte[]> commitments, int index) {
        if (commitments == null || commitments.isEmpty()) throw new IllegalArgumentException("No commitments.");
        if (index < 1 || index > ThresholdOprf.MAX_SHARES) throw new IllegalArgumentException("Bad index.");
        BigInteger x = BigInteger.valueOf(index), pow = BigInteger.ONE;
        ECPoint sum = P256Oprf.CURVE.getInfinity();
        for (byte[] c : commitments) {
            sum = sum.add(point(c).multiply(pow));
            pow = pow.multiply(x).mod(N);
        }
        return sum.normalize();
    }

    private static BigInteger eval(BigInteger[] coefficients, int index) {
        BigInteger x = BigInteger.valueOf(index), y = BigInteger.ZERO;
        for (int k = coefficients.length - 1; k >= 0; k--) y = y.multiply(x).add(coefficients[k]).mod(N);   // Horner
        return y;
    }

    private static BigInteger scalar(byte[] b) {
        if (b == null || b.length != SCALAR_BYTES) throw new IllegalArgumentException("A key must be 32 bytes.");
        BigInteger v = new BigInteger(1, b);
        if (!isScalar(v) || v.signum() == 0) throw new IllegalArgumentException("Not a valid P-256 scalar.");
        return v;
    }

    private static boolean isScalar(BigInteger v) {
        return v != null && v.signum() >= 0 && v.compareTo(N) < 0;
    }

    static ECPoint point(byte[] compressed) {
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

    private static byte[] enc(ECPoint p) {
        return p.normalize().getEncoded(true);
    }

    private static byte[] encNonIdentity(ECPoint p) {
        ECPoint n = p.normalize();
        if (n.isInfinity()) throw new IllegalStateException("The result is the identity (probability 2^-256): run a new ceremony.");
        return n.getEncoded(true);
    }

    private static BigInteger randomScalar() {
        return BigIntegers.createRandomInRange(BigInteger.ONE, N.subtract(BigInteger.ONE), P256Oprf.RANDOM);
    }
}
