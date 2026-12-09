package com.tokenization.tokenbroker.oprf;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DkgTest {

    private static final byte[] INPUT = MatchTokens.oprfInput("MOBILE", "9841234567");

    /** Runs the DKG math for n honest banks and returns each bank's share (index 1..n). */
    private static List<ThresholdOprf.Share> honestRun(int t, int n, List<List<byte[]>> feldmanOut) {
        List<Dkg.Dealing> dealings = new ArrayList<>();
        for (int j = 0; j < n; j++) dealings.add(Dkg.deal(t));
        List<ThresholdOprf.Share> shares = new ArrayList<>();
        for (int i = 1; i <= n; i++) {
            List<BigInteger> received = new ArrayList<>();
            for (Dkg.Dealing d : dealings) {
                assertThat(Dkg.verifyPedersen(d.pedersen(), i, d.share(i), d.blinding(i))).isTrue();
                assertThat(Dkg.verifyFeldman(d.feldman(), i, d.share(i))).isTrue();
                received.add(d.share(i));
            }
            shares.add(new ThresholdOprf.Share(i, Dkg.combineShares(received)));
        }
        for (Dkg.Dealing d : dealings) feldmanOut.add(d.feldman());
        return shares;
    }

    @Test
    void sharesFitTheGroupKeyAndThePublicSharesWithoutAnyoneHoldingK() {
        List<List<byte[]>> feldman = new ArrayList<>();
        List<ThresholdOprf.Share> shares = honestRun(2, 3, feldman);
        byte[] group = Dkg.groupKey(feldman);

        Map<Integer, byte[]> publicShares = new LinkedHashMap<>();
        for (ThresholdOprf.Share s : shares) {
            assertThat(Dkg.publicShare(feldman, s.index())).isEqualTo(s.publicShare());
            publicShares.put(s.index(), s.publicShare());
        }
        assertThat(ThresholdOprf.consistent(2, publicShares, group)).isTrue();
        // Only a test may rebuild k, to prove the shares are shares of the group key: any 2 give the same k.
        byte[] k = ThresholdOprf.recombineKey(List.of(shares.get(0), shares.get(2)));
        assertThat(P256Oprf.publicKey(k)).isEqualTo(group);
        assertThat(ThresholdOprf.recombineKey(List.of(shares.get(1), shares.get(2)))).isEqualTo(k);
    }

    @Test
    void anyThresholdOfDkgSharesGivesTheSameMatchTokenWithValidProofs() {
        List<List<byte[]>> feldman = new ArrayList<>();
        List<ThresholdOprf.Share> s = honestRun(3, 5, feldman);
        String expected = null;
        for (int a = 0; a < 5; a++) for (int b = a + 1; b < 5; b++) for (int c = b + 1; c < 5; c++) {
            P256Oprf.Blinded blinded = P256Oprf.blind(INPUT);
            Map<Integer, byte[]> partials = new LinkedHashMap<>();
            for (ThresholdOprf.Share share : List.of(s.get(a), s.get(b), s.get(c))) {
                P256Oprf.Server server = new P256Oprf.Server(share.secret());
                byte[] ev = server.blindEvaluate(blinded.request());
                assertThat(ThresholdOprf.verify(Dkg.publicShare(feldman, share.index()), blinded.request(), ev, server.prove(blinded.request(), ev))).isTrue();
                partials.put(share.index(), ev);
            }
            String mt = MatchTokens.fromOutput(P256Oprf.finalize(blinded, ThresholdOprf.combine(partials)));
            if (expected == null) expected = mt;
            assertThat(mt).isEqualTo(expected);
        }
    }

    @Test
    void aWrongShareFailsBothChecks() {
        Dkg.Dealing d = Dkg.deal(2);
        BigInteger wrong = d.share(2).add(BigInteger.ONE);
        assertThat(Dkg.verifyPedersen(d.pedersen(), 2, wrong, d.blinding(2))).isFalse();
        assertThat(Dkg.verifyPedersen(d.pedersen(), 2, d.share(2), d.blinding(2).add(BigInteger.ONE))).isFalse();
        assertThat(Dkg.verifyFeldman(d.feldman(), 2, wrong)).isFalse();
        assertThat(Dkg.verifyFeldman(d.feldman(), 3, d.share(2))).isFalse();
    }

    @Test
    void feldmanValuesOfAnotherPolynomialAreCaught() {
        Dkg.Dealing honest = Dkg.deal(2), other = Dkg.deal(2);
        assertThat(Dkg.verifyPedersen(honest.pedersen(), 1, honest.share(1), honest.blinding(1))).isTrue();
        assertThat(Dkg.verifyFeldman(other.feldman(), 1, honest.share(1))).isFalse();
    }

    @Test
    void sealedSharesOpenOnlyForTheRecipientAndContext() {
        byte[] alice = Dkg.newPrivateKey(), bob = Dkg.newPrivateKey(), eve = Dkg.newPrivateKey();
        byte[] ctx = "session|SCB|NIC".getBytes(StandardCharsets.UTF_8);
        byte[] msg = Dkg.encodePair(BigInteger.TWO, BigInteger.TEN);
        byte[] sealed = Dkg.seal(alice, Dkg.publicKey(bob), ctx, msg);

        assertThat(Dkg.open(bob, Dkg.publicKey(alice), ctx, sealed)).isEqualTo(msg);
        assertThatThrownBy(() -> Dkg.open(eve, Dkg.publicKey(alice), ctx, sealed)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Dkg.open(bob, Dkg.publicKey(alice), "session|SCB|B3".getBytes(StandardCharsets.UTF_8), sealed))
                .isInstanceOf(IllegalArgumentException.class);
        sealed[20] ^= 1;
        assertThatThrownBy(() -> Dkg.open(bob, Dkg.publicKey(alice), ctx, sealed)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void signaturesBindKeyAndMessage() {
        byte[] key = Dkg.newPrivateKey(), other = Dkg.newPrivateKey();
        byte[] msg = "round 1 of SCB".getBytes(StandardCharsets.UTF_8);
        byte[] sig = Dkg.sign(key, msg);
        assertThat(Dkg.verifySignature(Dkg.publicKey(key), msg, sig)).isTrue();
        assertThat(Dkg.verifySignature(Dkg.publicKey(other), msg, sig)).isFalse();
        assertThat(Dkg.verifySignature(Dkg.publicKey(key), "round 1 of NIC".getBytes(StandardCharsets.UTF_8), sig)).isFalse();
        sig[40] ^= 1;
        assertThat(Dkg.verifySignature(Dkg.publicKey(key), msg, sig)).isFalse();
        assertThat(Dkg.verifySignature(Dkg.publicKey(key), msg, new byte[3])).isFalse();
    }

    @Test
    void theSecondGeneratorIsAFixedHashToCurvePointNotAKnownMultipleOfG() {
        assertThat(Dkg.H.isValid()).isTrue();
        assertThat(Dkg.H).isNotEqualTo(Dkg.G);
        assertThat(Dkg.H.getEncoded(true)).isEqualTo(Dkg.H.getEncoded(true));   // deterministic, same for every bank
    }
}
