package com.tokenization.tokenbroker.oprf;

import org.junit.jupiter.api.Test;

import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ThresholdOprfTest {

    private static final byte[] INPUT = MatchTokens.oprfInput("MOBILE", "9841234567");

    /** The RFC 9497 A.3.1 key: splitting it must keep the RFC's own output, so splitting a live key changes no token. */
    private static final byte[] RFC_KEY = HexFormat.of().parseHex("159749d750713afe245d2d39ccfaae8381c53ce92d098a9375ee70739c7ac0bf");

    @Test
    void anyThresholdOfSharesGivesExactlyTheSingleKeyOutput() {
        byte[] key = P256Oprf.generatePrivateKey();
        byte[] expected = singleKeyOutput(key, INPUT);
        List<ThresholdOprf.Share> shares = ThresholdOprf.split(key, 2, 3);

        for (int[] pair : new int[][]{{0, 1}, {0, 2}, {1, 2}}) {
            assertThat(thresholdOutput(INPUT, shares.get(pair[0]), shares.get(pair[1]))).isEqualTo(expected);
        }
    }

    @Test
    void threeOfFiveWorksWithEveryTriple() {
        byte[] key = P256Oprf.generatePrivateKey();
        byte[] expected = singleKeyOutput(key, INPUT);
        List<ThresholdOprf.Share> s = ThresholdOprf.split(key, 3, 5);
        for (int a = 0; a < 5; a++) for (int b = a + 1; b < 5; b++) for (int c = b + 1; c < 5; c++) {
            assertThat(thresholdOutput(INPUT, s.get(a), s.get(b), s.get(c))).isEqualTo(expected);
        }
    }

    @Test
    void splittingTheRfcKeyKeepsTheRfcOutput() {
        byte[] input = HexFormat.of().parseHex("00");
        byte[] expected = singleKeyOutput(RFC_KEY, input);
        List<ThresholdOprf.Share> shares = ThresholdOprf.split(RFC_KEY, 2, 3);
        assertThat(thresholdOutput(input, shares.get(2), shares.get(0))).isEqualTo(expected);
        assertThat(HexFormat.of().formatHex(expected)).isEqualTo("a0b34de5fa4c5b6da07e72af73cc507cceeb48981b97b7285fc375345fe495dd");
    }

    @Test
    void fewerSharesThanTheThresholdGiveSomethingElse() {
        byte[] key = P256Oprf.generatePrivateKey();
        List<ThresholdOprf.Share> shares = ThresholdOprf.split(key, 3, 5);
        assertThat(thresholdOutput(INPUT, shares.get(0), shares.get(1))).isNotEqualTo(singleKeyOutput(key, INPUT));
    }

    @Test
    void sharesRecombineToTheKeyAndTheirPublicSharesToTheGroupKey() {
        byte[] key = P256Oprf.generatePrivateKey();
        List<ThresholdOprf.Share> shares = ThresholdOprf.split(key, 2, 4);
        assertThat(ThresholdOprf.recombineKey(List.of(shares.get(3), shares.get(1)))).isEqualTo(key);

        Map<Integer, byte[]> publicShares = publicShares(shares);
        byte[] group = P256Oprf.publicKey(key);
        assertThat(ThresholdOprf.combinePublicShares(Map.of(1, publicShares.get(1), 3, publicShares.get(3)))).isEqualTo(group);
        assertThat(ThresholdOprf.consistent(2, publicShares, group)).isTrue();
        assertThat(P256Oprf.fingerprintOfPublicKey(group)).isEqualTo(P256Oprf.fingerprint(key));
    }

    @Test
    void aForeignOrWrongPublicShareIsInconsistent() {
        byte[] key = P256Oprf.generatePrivateKey();
        Map<Integer, byte[]> publicShares = publicShares(ThresholdOprf.split(key, 2, 3));
        byte[] group = P256Oprf.publicKey(key);

        Map<Integer, byte[]> forged = new LinkedHashMap<>(publicShares);
        forged.put(3, P256Oprf.publicKey(P256Oprf.generatePrivateKey()));
        assertThat(ThresholdOprf.consistent(2, forged, group)).isFalse();
        assertThat(ThresholdOprf.consistent(2, publicShares, P256Oprf.publicKey(P256Oprf.generatePrivateKey()))).isFalse();
        assertThat(ThresholdOprf.consistent(3, publicShares, group)).isTrue();      // 2-of-3 shares also work 3 at a time
        assertThat(ThresholdOprf.consistent(4, publicShares, group)).isFalse();     // but there are only 3
    }

    @Test
    void aShareServiceProofVerifiesOnlyForItsOwnShareAndAnswer() {
        List<ThresholdOprf.Share> shares = ThresholdOprf.split(P256Oprf.generatePrivateKey(), 2, 3);
        P256Oprf.Server one = new P256Oprf.Server(shares.get(0).secret());
        P256Oprf.Blinded blinded = P256Oprf.blind(INPUT);
        byte[] evaluation = one.blindEvaluate(blinded.request());
        byte[] proof = one.prove(blinded.request(), evaluation);

        assertThat(ThresholdOprf.verify(shares.get(0).publicShare(), blinded.request(), evaluation, proof)).isTrue();
        // another bank's public share
        assertThat(ThresholdOprf.verify(shares.get(1).publicShare(), blinded.request(), evaluation, proof)).isFalse();
        // an answer computed with a different key, with a proof for that key
        P256Oprf.Server wrong = new P256Oprf.Server(P256Oprf.generatePrivateKey());
        byte[] wrongEval = wrong.blindEvaluate(blinded.request());
        assertThat(ThresholdOprf.verify(shares.get(0).publicShare(), blinded.request(), wrongEval, wrong.prove(blinded.request(), wrongEval))).isFalse();
        // the right answer with a proof for another request
        P256Oprf.Blinded other = P256Oprf.blind(INPUT);
        assertThat(ThresholdOprf.verify(shares.get(0).publicShare(), other.request(), evaluation, proof)).isFalse();
        // damaged or missing proofs
        byte[] flipped = proof.clone();
        flipped[40] ^= 1;
        assertThat(ThresholdOprf.verify(shares.get(0).publicShare(), blinded.request(), evaluation, flipped)).isFalse();
        assertThat(ThresholdOprf.verify(shares.get(0).publicShare(), blinded.request(), evaluation, null)).isFalse();
        assertThat(ThresholdOprf.verify(shares.get(0).publicShare(), blinded.request(), evaluation, new byte[3])).isFalse();
    }

    @Test
    void invalidSplitsAndPartialsAreRefused() {
        byte[] key = P256Oprf.generatePrivateKey();
        assertThatThrownBy(() -> ThresholdOprf.split(key, 1, 3)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ThresholdOprf.split(key, 4, 3)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ThresholdOprf.split(new byte[32], 2, 3)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ThresholdOprf.combine(Map.of())).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ThresholdOprf.combine(Map.of(0, new byte[P256Oprf.EVALUATION_BYTES]))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ThresholdOprf.combine(Map.of(1, new byte[5]))).isInstanceOf(IllegalArgumentException.class);
    }

    // ------------------------------------------------------------------ helpers

    private static byte[] singleKeyOutput(byte[] key, byte[] input) {
        P256Oprf.Blinded b = P256Oprf.blind(input);
        return P256Oprf.finalize(b, new P256Oprf.Server(key).blindEvaluate(b.request()));
    }

    private static byte[] thresholdOutput(byte[] input, ThresholdOprf.Share... shares) {
        P256Oprf.Blinded b = P256Oprf.blind(input);
        Map<Integer, byte[]> partials = new LinkedHashMap<>();
        for (ThresholdOprf.Share s : shares) {
            P256Oprf.Server server = new P256Oprf.Server(s.secret());
            byte[] evaluation = server.blindEvaluate(b.request());
            assertThat(ThresholdOprf.verify(s.publicShare(), b.request(), evaluation, server.prove(b.request(), evaluation))).isTrue();
            partials.put(s.index(), evaluation);
        }
        return P256Oprf.finalize(b, ThresholdOprf.combine(partials));
    }

    private static Map<Integer, byte[]> publicShares(List<ThresholdOprf.Share> shares) {
        Map<Integer, byte[]> out = new LinkedHashMap<>();
        shares.forEach(s -> out.put(s.index(), s.publicShare()));
        return out;
    }

}
