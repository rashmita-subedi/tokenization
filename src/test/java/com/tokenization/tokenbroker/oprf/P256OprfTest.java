package com.tokenization.tokenbroker.oprf;

import org.bouncycastle.math.ec.ECPoint;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class P256OprfTest {

    private static final HexFormat HEX = HexFormat.of();

    @Test
    void hashToCurveMatchesRfc9380Vectors() {
        byte[] dst = "QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_".getBytes(StandardCharsets.US_ASCII);
        ECPoint empty = P256Oprf.hashToCurve(new byte[0], dst);
        assertThat(empty.getAffineXCoord().toBigInteger().toString(16)).isEqualTo("2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4");
        assertThat(empty.getAffineYCoord().toBigInteger().toString(16)).isEqualTo("8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415");
        ECPoint abc = P256Oprf.hashToCurve("abc".getBytes(StandardCharsets.US_ASCII), dst);
        assertThat(abc.getAffineXCoord().toBigInteger().toString(16)).isEqualTo("bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f");
        assertThat(abc.getAffineYCoord().toBigInteger().toString(16)).isEqualTo("5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e");
    }

    /** RFC 9497 appendix A.3.1 (P256-SHA256, OPRF mode), test vectors 1 and 2. */
    @Test
    void oprfMatchesRfc9497Vectors() {
        var server = new P256Oprf.Server(HEX.parseHex("159749d750713afe245d2d39ccfaae8381c53ce92d098a9375ee70739c7ac0bf"));
        BigInteger blind = new BigInteger("3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364", 16);
        String[][] vectors = {
                {"00", "03723a1e5c09b8b9c18d1dcbca29e8007e95f14f4732d9346d490ffc195110368d",
                        "030de02ffec47a1fd53efcdd1c6faf5bdc270912b8749e783c7ca75bb412958832",
                        "a0b34de5fa4c5b6da07e72af73cc507cceeb48981b97b7285fc375345fe495dd"},
                {"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", "03cc1df781f1c2240a64d1c297b3f3d16262ef5d4cf102734882675c26231b0838",
                        "03a0395fe3828f2476ffcd1f4fe540e5a8489322d398be3c4e5a869db7fcb7c52c",
                        "c748ca6dd327f0ce85f4ae3a8cd6d4d5390bbb804c9e12dcf94f853fece3dcce"},
        };
        for (String[] v : vectors) {
            P256Oprf.Blinded b = P256Oprf.blind(HEX.parseHex(v[0]), blind);
            assertThat(HEX.formatHex(b.request())).isEqualTo("0001" + v[1]);
            byte[] evaluation = server.blindEvaluate(b.request());
            assertThat(HEX.formatHex(evaluation)).isEqualTo("0001" + v[2] + "00");
            assertThat(HEX.formatHex(P256Oprf.finalize(b, evaluation))).isEqualTo(v[3]);
        }
    }

    @Test
    void outputDoesNotDependOnTheRandomBlinding() {
        var server = new P256Oprf.Server(P256Oprf.generatePrivateKey());
        byte[] input = MatchTokens.oprfInput("MOBILE", "9812345678");
        P256Oprf.Blinded b1 = P256Oprf.blind(input), b2 = P256Oprf.blind(input);
        assertThat(b1.request()).isNotEqualTo(b2.request());
        assertThat(P256Oprf.finalize(b1, server.blindEvaluate(b1.request())))
                .isEqualTo(P256Oprf.finalize(b2, server.blindEvaluate(b2.request())));
    }

    @Test
    void rejectsMalformedRequestsAndKeys() {
        var server = new P256Oprf.Server(P256Oprf.generatePrivateKey());
        byte[] notAPoint = new byte[35];
        Arrays.fill(notAPoint, (byte) 7);
        assertThatThrownBy(() -> server.blindEvaluate(notAPoint)).isInstanceOf(IllegalArgumentException.class);
        byte[] badX = new byte[35];
        badX[1] = 1; badX[2] = 2; Arrays.fill(badX, 3, 35, (byte) 0xff);          // x >= p
        assertThatThrownBy(() -> server.blindEvaluate(badX)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> server.blindEvaluate(new byte[3])).isInstanceOf(IllegalArgumentException.class);

        assertThat(P256Oprf.isValidPrivateKey(new byte[32])).isFalse();
        assertThat(P256Oprf.isValidPrivateKey(new byte[]{0})).isFalse();
        assertThat(P256Oprf.isValidPrivateKey(P256Oprf.N.toByteArray())).isFalse();
        assertThat(P256Oprf.isValidPrivateKey(P256Oprf.generatePrivateKey())).isTrue();
    }

    @Test
    void matchTokenIsFirst128BitsInHex() {
        byte[] out = new byte[32];
        Arrays.fill(out, (byte) 0xab);
        assertThat(MatchTokens.fromOutput(out)).isEqualTo("mt_" + "ab".repeat(16));
        assertThat(MatchTokens.isValid("mt_" + "ab".repeat(16))).isTrue();
        assertThat(MatchTokens.isValid("mt_" + "AB".repeat(16))).isFalse();
    }
}
