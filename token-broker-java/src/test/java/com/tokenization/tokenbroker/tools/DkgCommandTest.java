package com.tokenization.tokenbroker.tools;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tokenization.tokenbroker.client.ShareDirectory;
import com.tokenization.tokenbroker.oprf.Dkg;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.tokenization.tokenbroker.oprf.ThresholdOprf;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Whole ceremonies through the command and its files: three banks, any two needed. */
class DkgCommandTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HexFormat HEX = HexFormat.of();
    private static final List<String> BANKS = List.of("SCB", "NIC", "B3");

    @TempDir Path tmp;
    private Path dir;
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();
    private PrintStream oldErr, oldOut;

    @BeforeEach
    void setUp() {
        dir = tmp.resolve("ceremony");
        oldErr = System.err;
        oldOut = System.out;
        System.setErr(new PrintStream(err, true, StandardCharsets.UTF_8));
        System.setOut(new PrintStream(new ByteArrayOutputStream()));
    }

    @AfterEach
    void tearDown() {
        System.setErr(oldErr);
        System.setOut(oldOut);
    }

    private int dkg(String... args) {
        return DkgCommand.run(args, Map.of());
    }

    private Path state(String bank) {
        return tmp.resolve("private-" + bank);
    }

    private int step(String round, String bank, String... extra) {
        List<String> a = new ArrayList<>(List.of(round, "--dir=" + dir, "--bank=" + bank, "--state=" + state(bank)));
        a.addAll(List.of(extra));
        return dkg(a.toArray(String[]::new));
    }

    private String confirm() {
        String e = err.toString(StandardCharsets.UTF_8);
        int i = e.indexOf("--confirm=");
        return e.substring(i + 10, i + 42);
    }

    /** init, keys, and the fingerprint every bank confirmed. */
    private String initAndKeys() {
        assertThat(dkg("init", "--dir=" + dir, "--threshold=2", "--member=SCB=https://share.scb:8096",
                "--member=NIC=https://share.nic:8096", "--member=B3=https://share.b3:8096")).isZero();
        for (String b : BANKS) assertThat(step("keys", b)).isZero();
        assertThat(step("round1", "SCB")).as("without --confirm it only prints the fingerprint").isEqualTo(2);
        return confirm();
    }

    private void allRound(String round, String confirm) {
        for (String b : BANKS) {
            int rc = confirm == null ? step(round, b) : step(round, b, "--confirm=" + confirm);
            assertThat(rc).as(round + " " + b + ": " + err).isZero();
        }
    }

    private byte[] shareOf(String bank, int index) throws Exception {
        return HEX.parseHex(Files.readString(state(bank).resolve("share-" + index + "-" + bank + ".hex")).trim());
    }

    @Test
    void anHonestCeremonyGivesConsistentSharesAndAShareDirectory() throws Exception {
        String fp = initAndKeys();
        allRound("round1", fp);
        allRound("round2", null);
        allRound("round3", null);
        assertThat(dkg("finish", "--dir=" + dir)).isZero();

        ShareDirectory sd = ShareDirectory.load(dir.resolve("shares.json"));
        assertThat(sd.threshold()).isEqualTo(2);
        List<ThresholdOprf.Share> shares = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            String bank = BANKS.get(i);
            ThresholdOprf.Share s = new ThresholdOprf.Share(i + 1, shareOf(bank, i + 1));
            assertThat(s.publicShare()).isEqualTo(sd.member(bank).orElseThrow().publicShare());
            shares.add(s);
        }
        byte[] k = ThresholdOprf.recombineKey(List.of(shares.get(0), shares.get(1)));   // only a test rebuilds k
        assertThat(P256Oprf.publicKey(k)).isEqualTo(sd.groupPublicKey());
        assertThat(ThresholdOprf.recombineKey(List.of(shares.get(1), shares.get(2)))).isEqualTo(k);

        // the polynomials are deleted; finish can be re-run by anyone as an audit
        assertThat(Files.list(state("SCB")).map(p -> p.getFileName().toString())).noneMatch(n -> n.contains("dealing"));
        assertThat(dkg("finish", "--dir=" + dir)).isZero();
    }

    @Test
    void roundsWaitForMissingFilesAndRefuseDealingTwice() {
        String fp = initAndKeys();
        assertThat(step("round1", "SCB", "--confirm=" + fp)).isZero();
        assertThat(step("round2", "SCB")).as("NIC and B3 have not dealt").isEqualTo(3);
        assertThat(step("round1", "SCB", "--confirm=" + fp)).as("no second dealing").isEqualTo(1);
        assertThat(step("round1", "NIC", "--confirm=0000000000000000")).as("wrong fingerprint").isEqualTo(2);
    }

    @Test
    void aChangedRoundFileIsRejectedAsForged() throws Exception {
        String fp = initAndKeys();
        allRound("round1", fp);
        Path f = dir.resolve("round1-NIC.json");
        ObjectNode n = (ObjectNode) JSON.readTree(f.toFile());
        ArrayNode ped = (ArrayNode) n.get("pedersen");
        ped.set(0, ped.get(1));
        JSON.writeValue(f.toFile(), n);
        assertThat(step("round2", "SCB")).isEqualTo(4);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("is not signed by NIC");
    }

    @Test
    void aDealerSendingABadShareIsBlamedPublicly() throws Exception {
        String fp = initAndKeys();
        allRound("round1", fp);
        // NIC cheats: it replaces the share it sent SCB with a random one, and signs the file properly with its own key.
        Map<String, byte[]> nic = privateKeys("NIC");
        ObjectNode r1 = unsigned("round1-NIC.json");
        byte[] scbPub = HEX.parseHex(JSON.readTree(dir.resolve("key-SCB.json").toFile()).path("encryptionKey").asText());
        String sid = JSON.readTree(dir.resolve("ceremony.json").toFile()).path("sessionId").asText();
        byte[] ctx = ("token-broker DKG share|" + sid + "|NIC|SCB").getBytes(StandardCharsets.UTF_8);
        byte[] bad = Dkg.seal(nic.get("encryptionKey"), scbPub, ctx, Dkg.encodePair(BigInteger.valueOf(7), BigInteger.valueOf(9)));
        ((ObjectNode) r1.get("shares")).put("SCB", Base64.getEncoder().encodeToString(bad));
        sign("round1-NIC.json", r1, nic.get("signingKey"));

        assertThat(step("round2", "SCB")).as("SCB complains").isEqualTo(4);
        assertThat(step("round2", "NIC")).isZero();
        assertThat(step("round2", "B3")).isZero();
        err.reset();
        assertThat(step("round3", "B3")).isEqualTo(4);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("CEREMONY ABORTED").contains("NIC: sent SCB a share that does not match");
        assertThat(err.toString(StandardCharsets.UTF_8)).doesNotContain("SCB: complained");
    }

    @Test
    void aFalseComplaintBlamesTheComplainer() throws Exception {
        String fp = initAndKeys();
        allRound("round1", fp);
        allRound("round2", null);
        // SCB lies: it replaces its round 2 with a complaint about NIC's (correct) share.
        Map<String, byte[]> scb = privateKeys("SCB");
        ObjectNode r2 = unsigned("round2-SCB.json");
        r2.remove("feldman");
        r2.put("ok", false);
        r2.putArray("complaints").add("NIC");
        r2.put("transportPrivateKey", HEX.formatHex(scb.get("encryptionKey")));
        sign("round2-SCB.json", r2, scb.get("signingKey"));

        err.reset();
        assertThat(dkg("finish", "--dir=" + dir)).isEqualTo(4);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("SCB: complained about a correct share from NIC");
    }

    @Test
    void round2ValuesThatDoNotMatchTheSharesAreCaughtInRound3() throws Exception {
        String fp = initAndKeys();
        allRound("round1", fp);
        // B3 cheats in round 2: it publishes Feldman values of a different polynomial (to steer the group key).
        for (String b : BANKS) assertThat(step("round2", b)).isZero();
        Map<String, byte[]> b3 = privateKeys("B3");
        ObjectNode r2 = unsigned("round2-B3.json");
        ArrayNode f = r2.putArray("feldman");
        for (byte[] p : Dkg.deal(2).feldman()) f.add(HEX.formatHex(p));
        sign("round2-B3.json", r2, b3.get("signingKey"));

        assertThat(step("round3", "SCB")).isEqualTo(4);
        err.reset();
        assertThat(dkg("finish", "--dir=" + dir)).isEqualTo(4);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("B3: published round-2 values that do not match");
        assertThat(dir.resolve("shares.json")).doesNotExist();
    }

    // ---------------------------------------------------------------- helpers that play a cheating bank

    private Map<String, byte[]> privateKeys(String bank) throws Exception {
        Path f;
        try (var s = Files.list(state(bank))) {
            f = s.filter(p -> p.getFileName().toString().endsWith("-transport.json")).findFirst().orElseThrow();
        }
        var n = JSON.readTree(f.toFile());
        return Map.of("encryptionKey", HEX.parseHex(n.path("encryptionKey").asText()), "signingKey", HEX.parseHex(n.path("signingKey").asText()));
    }

    private ObjectNode unsigned(String file) throws Exception {
        ObjectNode n = (ObjectNode) JSON.readTree(dir.resolve(file).toFile());
        n.remove("signature");
        return n;
    }

    private void sign(String file, ObjectNode body, byte[] key) throws Exception {
        body.put("signature", HEX.formatHex(Dkg.sign(key, JSON.writeValueAsBytes(body))));
        JSON.writeValue(dir.resolve(file).toFile(), body);
    }
}
