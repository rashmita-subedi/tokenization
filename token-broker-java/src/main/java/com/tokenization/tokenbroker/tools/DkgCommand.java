package com.tokenization.tokenbroker.tools;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tokenization.tokenbroker.client.ShareDirectory;
import com.tokenization.tokenbroker.oprf.Dkg;
import com.tokenization.tokenbroker.oprf.P256Oprf;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The distributed key generation ceremony for threshold mode ({@link Dkg}). Nobody, not even for a moment, holds the
 * whole OPRF key. The banks exchange files through a shared ceremony folder (anyone may carry them: every file after
 * the keys is signed, and the private shares inside are encrypted to their recipient). Each bank keeps its own private
 * state folder, which never leaves the bank.
 *
 * <pre>
 *   dkg init   --threshold=T --member=BANK=URL ... --dir=CEREMONY        coordinator: writes ceremony.json (public)
 *   dkg keys   --dir=CEREMONY --bank=SCB --state=PRIVATE                  each bank: transport and signing keys
 *   dkg round1 --dir=CEREMONY --bank=SCB --state=PRIVATE --confirm=FP     each bank, once every key is in: deal
 *   dkg round2 --dir=CEREMONY --bank=SCB --state=PRIVATE                  each bank: check received shares, publish A_jk
 *   dkg round3 --dir=CEREMONY --bank=SCB --state=PRIVATE                  each bank: check A_jk, write its own share
 *   dkg finish --dir=CEREMONY                                             anyone: verify everything, write shares.json
 * </pre>
 * <b>Complaints.</b> A bank that receives a bad share publishes a complaint together with its transport private key
 * (the ceremony is then abandoned, so that key protects nothing any more). Anyone can then decrypt the disputed share and
 * decide publicly who cheated: the dealer (bad share) or the complainer (false complaint). The ceremony aborts naming
 * the cheater, and a new ceremony is started without it. A cheater can so force at most one restart and is then excluded.
 */
public final class DkgCommand {

    static final int VERSION = 1;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final ObjectMapper PRETTY = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    private static final HexFormat HEX = HexFormat.of();
    private static final Base64.Encoder B64 = Base64.getEncoder();
    private static final Base64.Decoder B64D = Base64.getDecoder();

    private DkgCommand() { }

    /** Raised for a problem the operator must act on; the message is printed as is. */
    static final class Stop extends RuntimeException {
        final int code;
        Stop(int code, String message) {
            super(message);
            this.code = code;
        }
    }

    public static int run(String[] args, Map<String, String> env) {
        if (args.length == 0) return usage(null);
        Map<String, String> opt = new HashMap<>();
        List<String> members = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (!a.startsWith("--") || !a.contains("=")) return usage("Unknown argument \"" + a + "\".");
            String k = a.substring(2, a.indexOf('=')), v = a.substring(a.indexOf('=') + 1);
            if (k.equals("member")) members.add(v);
            else opt.put(k, v);
        }
        try {
            switch (args[0]) {
                case "init" -> init(opt, members);
                case "keys" -> keys(open(opt), opt);
                case "round1" -> round1(open(opt), opt);
                case "round2" -> round2(open(opt), opt);
                case "round3" -> round3(open(opt), opt);
                case "finish" -> finish(open(opt));
                default -> {
                    return usage("Unknown dkg step \"" + args[0] + "\".");
                }
            }
            return 0;
        } catch (Stop s) {
            System.err.println(s.getMessage());
            return s.code;
        } catch (IOException | UncheckedIOException | IllegalArgumentException | IllegalStateException e) {
            System.err.println("dkg " + args[0] + " failed: " + e.getMessage());
            return 1;
        }
    }

    // ---------------------------------------------------------------- the ceremony definition

    record Member(int index, String bank, String url) { }

    record Ceremony(Path dir, String sessionId, int threshold, List<Member> members) {
        Member member(String bank) {
            return members.stream().filter(m -> m.bank().equalsIgnoreCase(bank)).findFirst()
                    .orElseThrow(() -> new Stop(1, "Bank " + bank + " is not a member of this ceremony."));
        }
        Path file(String kind, Member m) {
            return dir.resolve(kind + "-" + m.bank() + ".json");
        }
    }

    private static void init(Map<String, String> opt, List<String> memberArgs) throws IOException {
        Path dir = path(opt, "dir");
        int t = parseInt(opt.get("threshold"), "threshold");
        if (memberArgs.size() < 2) throw new Stop(1, "Give every bank that will hold a share: --member=BANK=https://share-service-url");
        if (t < 2 || t > memberArgs.size()) throw new Stop(1, "Need 2 <= threshold <= number of members.");
        if (Files.exists(dir.resolve("ceremony.json"))) throw new Stop(1, dir.resolve("ceremony.json") + " already exists; use a new folder for a new ceremony.");
        ObjectNode root = JSON.createObjectNode();
        root.put("version", VERSION);
        byte[] sid = new byte[16];
        new java.security.SecureRandom().nextBytes(sid);
        root.put("sessionId", HEX.formatHex(sid));
        root.put("threshold", t);
        ArrayNode ms = root.putArray("members");
        Set<String> seen = new LinkedHashSet<>();
        int index = 1;
        for (String m : memberArgs) {
            int eq = m.indexOf('=');
            if (eq < 1) throw new Stop(1, "--member must be BANK=URL, got " + m);
            String bank = m.substring(0, eq).toUpperCase(Locale.ROOT);
            if (!bank.matches("[A-Z0-9_]{2,20}")) throw new Stop(1, "Bank code " + bank + " must be 2-20 letters, digits or _.");
            if (!seen.add(bank)) throw new Stop(1, "Bank " + bank + " appears twice.");
            ObjectNode o = ms.addObject();
            o.put("index", index++);
            o.put("bank", bank);
            o.put("url", m.substring(eq + 1));
        }
        Files.createDirectories(dir);
        PRETTY.writeValue(dir.resolve("ceremony.json").toFile(), root);
        System.out.println("Ceremony " + HEX.formatHex(sid) + ": " + memberArgs.size() + " banks, any " + t + " needed.");
        System.out.println("Give " + dir.resolve("ceremony.json") + " to every bank. Next, at each bank: dkg keys");
    }

    private static Ceremony open(Map<String, String> opt) throws IOException {
        Path dir = path(opt, "dir");
        Path f = dir.resolve("ceremony.json");
        if (!Files.exists(f)) throw new Stop(1, "No " + f + ": run dkg init first.");
        JsonNode root = JSON.readTree(f.toFile());
        if (root.path("version").asInt() != VERSION) throw new Stop(1, "Unsupported ceremony version.");
        List<Member> members = new ArrayList<>();
        for (JsonNode m : root.path("members")) members.add(new Member(m.path("index").asInt(), m.path("bank").asText(), m.path("url").asText()));
        return new Ceremony(dir, root.path("sessionId").asText(), root.path("threshold").asInt(), List.copyOf(members));
    }

    // ---------------------------------------------------------------- keys

    private static void keys(Ceremony c, Map<String, String> opt) throws IOException {
        Member me = c.member(need(opt, "bank"));
        Path state = path(opt, "state");
        Path secret = state.resolve("dkg-" + c.sessionId() + "-transport.json");
        if (Files.exists(c.file("key", me)) || Files.exists(secret)) throw new Stop(1, "Keys for " + me.bank() + " already exist in this ceremony.");
        byte[] enc = Dkg.newPrivateKey(), sig = Dkg.newPrivateKey();
        ObjectNode priv = JSON.createObjectNode();
        priv.put("encryptionKey", HEX.formatHex(enc));
        priv.put("signingKey", HEX.formatHex(sig));
        writeSecret(secret, priv);
        ObjectNode pub = JSON.createObjectNode();
        pub.put("sessionId", c.sessionId());
        pub.put("bank", me.bank());
        pub.put("encryptionKey", HEX.formatHex(Dkg.publicKey(enc)));
        pub.put("signingKey", HEX.formatHex(Dkg.publicKey(sig)));
        PRETTY.writeValue(c.file("key", me).toFile(), pub);
        System.out.println(me.bank() + ": public keys written to " + c.file("key", me) + " (copy it to the ceremony folder of every bank).");
        System.out.println("Private keys kept in " + secret + ": never copy this file.");
    }

    record Keys(byte[] encryption, byte[] signing) { }

    /** All banks' public keys, and the transcript fingerprint that every bank must confirm out of band. */
    private static Map<String, Keys> publicKeys(Ceremony c) throws IOException {
        Map<String, Keys> keys = new LinkedHashMap<>();
        List<String> missing = new ArrayList<>();
        for (Member m : c.members()) {
            Path f = c.file("key", m);
            if (!Files.exists(f)) {
                missing.add(m.bank());
                continue;
            }
            JsonNode k = JSON.readTree(f.toFile());
            if (!c.sessionId().equals(k.path("sessionId").asText()) || !m.bank().equals(k.path("bank").asText())) {
                throw new Stop(1, f + " belongs to another ceremony or bank.");
            }
            byte[] e = hex(k, "encryptionKey"), s = hex(k, "signingKey");
            if (!Dkg.isValidPoint(e) || !Dkg.isValidPoint(s)) throw new Stop(1, f + " holds an invalid key.");
            keys.put(m.bank(), new Keys(e, s));
        }
        if (!missing.isEmpty()) throw new Stop(3, "Waiting for the public keys of: " + String.join(", ", missing));
        return keys;
    }

    static String keysFingerprint(Ceremony c, Map<String, Keys> keys) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            d.update(("token-broker DKG v1|" + c.sessionId() + "|" + c.threshold()).getBytes(StandardCharsets.UTF_8));
            for (Member m : c.members()) {
                Keys k = keys.get(m.bank());
                d.update(("|" + m.index() + "|" + m.bank() + "|" + m.url() + "|").getBytes(StandardCharsets.UTF_8));
                d.update(k.encryption());
                d.update(k.signing());
            }
            return HEX.formatHex(d.digest());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Keys myKeys(Ceremony c, Path state, Member me, Map<String, Keys> published) throws IOException {
        Path secret = state.resolve("dkg-" + c.sessionId() + "-transport.json");
        if (!Files.exists(secret)) throw new Stop(1, "No private keys in " + state + " for this ceremony: run dkg keys for " + me.bank() + " first.");
        JsonNode p = JSON.readTree(secret.toFile());
        Keys k = new Keys(hex(p, "encryptionKey"), hex(p, "signingKey"));
        Keys pub = published.get(me.bank());
        if (!java.util.Arrays.equals(Dkg.publicKey(k.encryption()), pub.encryption()) || !java.util.Arrays.equals(Dkg.publicKey(k.signing()), pub.signing())) {
            throw new Stop(1, "The published key file of " + me.bank() + " does not match its private keys: it was replaced. Stop the ceremony.");
        }
        return k;
    }

    // ---------------------------------------------------------------- round 1: deal

    private static void round1(Ceremony c, Map<String, String> opt) throws IOException {
        Member me = c.member(need(opt, "bank"));
        Path state = path(opt, "state");
        Map<String, Keys> keys = publicKeys(c);
        String fp = keysFingerprint(c, keys);
        String confirm = opt.get("confirm");
        if (confirm == null || confirm.length() < 16 || !fp.startsWith(confirm.toLowerCase(Locale.ROOT))) {
            throw new Stop(2, "Every bank must see the same keys. Key-set fingerprint: " + group(fp.substring(0, 32)) + "\n"
                    + "Compare it with every other bank over a separate channel (call, in the room), then run again with --confirm="
                    + fp.substring(0, 32));
        }
        Keys mine = myKeys(c, state, me, keys);
        Path dealingFile = state.resolve("dkg-" + c.sessionId() + "-dealing.json");
        if (Files.exists(c.file("round1", me)) || Files.exists(dealingFile)) {
            throw new Stop(1, me.bank() + " has already dealt in this ceremony. Dealing twice is not allowed (it would let a bank choose between keys).");
        }
        Dkg.Dealing d = Dkg.deal(c.threshold());
        ObjectNode secret = JSON.createObjectNode();
        ArrayNode a = secret.putArray("a"), b = secret.putArray("b");
        for (int k = 0; k < c.threshold(); k++) {
            a.add(d.a()[k].toString(16));
            b.add(d.b()[k].toString(16));
        }
        writeSecret(dealingFile, secret);

        ObjectNode body = header(c, 1, me, fp);
        ArrayNode ped = body.putArray("pedersen");
        for (byte[] p : d.pedersen()) ped.add(HEX.formatHex(p));
        ObjectNode shares = body.putObject("shares");
        for (Member m : c.members()) {
            if (m.equals(me)) continue;
            byte[] pt = Dkg.encodePair(d.share(m.index()), d.blinding(m.index()));
            shares.put(m.bank(), B64.encodeToString(Dkg.seal(mine.encryption(), keys.get(m.bank()).encryption(), context(c, me, m), pt)));
        }
        d.destroy();
        writeSigned(c.file("round1", me), body, mine.signing());
        System.out.println(me.bank() + ": round 1 written to " + c.file("round1", me) + " (commitments + a share encrypted to each bank).");
        System.out.println("Copy it to every bank. When every bank's round1 file is in: dkg round2");
    }

    // ---------------------------------------------------------------- round 2: check shares, publish Feldman values

    private static void round2(Ceremony c, Map<String, String> opt) throws IOException {
        Member me = c.member(need(opt, "bank"));
        Path state = path(opt, "state");
        Map<String, Keys> keys = publicKeys(c);
        String fp = keysFingerprint(c, keys);
        Keys mine = myKeys(c, state, me, keys);
        Map<String, JsonNode> r1 = readRound(c, 1, keys, fp);
        if (Files.exists(c.file("round2", me))) throw new Stop(1, me.bank() + " has already sent round 2.");

        List<String> complaints = new ArrayList<>();
        for (Member j : c.members()) {
            if (j.equals(me)) continue;
            BigInteger[] st = receivedShare(c, r1, keys, mine.encryption(), j, me);
            if (st == null || !Dkg.verifyPedersen(points(r1.get(j.bank()), "pedersen"), me.index(), st[0], st[1])) complaints.add(j.bank());
        }
        ObjectNode body = header(c, 2, me, fp);
        if (!complaints.isEmpty()) {
            complain(body, complaints, mine);
            writeSigned(c.file("round2", me), body, mine.signing());
            throw new Stop(4, me.bank() + ": the shares from " + String.join(", ", complaints) + " do not match their commitments. "
                    + "A complaint was published (with this ceremony's transport key, so anyone can check it). The ceremony is aborted: "
                    + "run dkg finish to see who is to blame.");
        }
        Dkg.Dealing d = loadDealing(c, state);
        body.put("ok", true);
        ArrayNode f = body.putArray("feldman");
        for (byte[] p : d.feldman()) f.add(HEX.formatHex(p));
        d.destroy();
        writeSigned(c.file("round2", me), body, mine.signing());
        System.out.println(me.bank() + ": every received share matches its dealer's commitments. Round 2 written to " + c.file("round2", me) + ".");
        System.out.println("Copy it to every bank. When every bank's round2 file is in: dkg round3");
    }

    // ---------------------------------------------------------------- round 3: check Feldman values, keep own share

    private static void round3(Ceremony c, Map<String, String> opt) throws IOException {
        Member me = c.member(need(opt, "bank"));
        Path state = path(opt, "state");
        Map<String, Keys> keys = publicKeys(c);
        String fp = keysFingerprint(c, keys);
        Keys mine = myKeys(c, state, me, keys);
        Map<String, JsonNode> r1 = readRound(c, 1, keys, fp);
        Map<String, JsonNode> r2 = readPresent(c, 2, keys, fp);
        abortOnComplaints(c, r1, r2, keys, 2);
        requireAll(c, 2, r2);
        if (Files.exists(c.file("round3", me))) throw new Stop(1, me.bank() + " has already sent round 3.");

        Dkg.Dealing d = loadDealing(c, state);
        List<BigInteger> received = new ArrayList<>();
        List<String> complaints = new ArrayList<>();
        for (Member j : c.members()) {
            BigInteger[] st = j.equals(me) ? new BigInteger[]{d.share(me.index())} : receivedShare(c, r1, keys, mine.encryption(), j, me);
            if (st == null) throw new IllegalStateException("the share from " + j.bank() + " no longer decrypts");
            BigInteger s = st[0];
            if (!Dkg.verifyFeldman(points(r2.get(j.bank()), "feldman"), me.index(), s)) complaints.add(j.bank());
            received.add(s);
        }
        d.destroy();
        ObjectNode body = header(c, 3, me, fp);
        if (!complaints.isEmpty()) {
            complain(body, complaints, mine);
            writeSigned(c.file("round3", me), body, mine.signing());
            throw new Stop(4, me.bank() + ": the round-2 values of " + String.join(", ", complaints) + " do not match the shares they sent. "
                    + "A complaint was published. The ceremony is aborted: run dkg finish to see who is to blame.");
        }
        byte[] share = Dkg.combineShares(received);
        List<List<byte[]>> feldman = new ArrayList<>();
        for (Member j : c.members()) feldman.add(points(r2.get(j.bank()), "feldman"));
        byte[] publicShare = Dkg.publicShare(feldman, me.index());
        if (!java.util.Arrays.equals(P256Oprf.publicKey(share), publicShare)) throw new IllegalStateException("Own share does not match the public values.");
        Path shareFile = state.resolve("share-" + me.index() + "-" + me.bank() + ".hex");
        Files.writeString(shareFile, HEX.formatHex(share));
        restrict(shareFile);
        java.util.Arrays.fill(share, (byte) 0);
        Files.deleteIfExists(state.resolve("dkg-" + c.sessionId() + "-dealing.json"));   // the polynomials are no longer needed

        body.put("ok", true);
        body.put("publicShare", HEX.formatHex(publicShare));
        body.put("groupPublicKey", HEX.formatHex(Dkg.groupKey(feldman)));
        writeSigned(c.file("round3", me), body, mine.signing());
        System.out.println(me.bank() + ": all values check out. Your SECRET key share (share " + me.index() + "): " + shareFile);
        System.out.println("  Load it into " + me.bank() + "'s OpenBao, then delete the file:");
        System.out.println("    bao kv put secret/token-broker-share oprf_private_key_hex=$(cat " + shareFile + ")");
        System.out.println("  Run the share service with BROKER_MODE=share SHARE_INDEX=" + me.index() + " BAO_PATH=token-broker-share SHARES_FILE=shares.json");
        System.out.println("Copy " + c.file("round3", me) + " to every bank. When all are in, anyone runs: dkg finish");
    }

    // ---------------------------------------------------------------- finish: public verification, shares.json

    private static void finish(Ceremony c) throws IOException {
        Map<String, Keys> keys = publicKeys(c);
        String fp = keysFingerprint(c, keys);
        Map<String, JsonNode> r1 = readRound(c, 1, keys, fp);
        Map<String, JsonNode> r2 = readPresent(c, 2, keys, fp);
        abortOnComplaints(c, r1, r2, keys, 2);
        requireAll(c, 2, r2);
        Map<String, JsonNode> r3 = readPresent(c, 3, keys, fp);
        abortOnComplaints(c, r1, r2, keys, 3, r3);
        requireAll(c, 3, r3);

        List<List<byte[]>> feldman = new ArrayList<>();
        for (Member j : c.members()) feldman.add(points(r2.get(j.bank()), "feldman"));
        byte[] group = Dkg.groupKey(feldman);
        List<ShareDirectory.Member> members = new ArrayList<>();
        for (Member m : c.members()) {
            byte[] ps = Dkg.publicShare(feldman, m.index());
            JsonNode r = r3.get(m.bank());
            if (!HEX.formatHex(ps).equals(r.path("publicShare").asText()) || !HEX.formatHex(group).equals(r.path("groupPublicKey").asText())) {
                throw new Stop(4, m.bank() + "'s confirmed public share or group key differs from the public values. The ceremony is aborted.");
            }
            members.add(new ShareDirectory.Member(m.index(), m.bank(), m.url(), ps));
        }
        ShareDirectory dir = new ShareDirectory(1, c.threshold(), group, members);   // checks every public share fits the group key
        Path out = c.dir().resolve("shares.json");
        if (Files.exists(out)) {
            if (!ShareDirectory.load(out).fingerprint().equals(dir.fingerprint())) throw new Stop(4, out + " exists and differs from this ceremony's result.");
            System.out.println("Verified again: " + out + " matches the ceremony transcript.");
        } else {
            dir.write(out);
            System.out.println("Ceremony complete. Every signature, commitment and confirmation checks out.");
            System.out.println("Share directory (public, give to every bank and the registry): " + out);
        }
        System.out.println("Key fingerprint: " + dir.fingerprint());
        System.out.println("The whole OPRF key was never computed by anyone; " + c.threshold() + " of " + c.members().size() + " banks' share services are needed.");
    }

    // ---------------------------------------------------------------- complaints

    private static void complain(ObjectNode body, List<String> against, Keys mine) {
        body.put("ok", false);
        ArrayNode a = body.putArray("complaints");
        against.forEach(a::add);
        body.put("transportPrivateKey", HEX.formatHex(mine.encryption()));
    }

    private static void abortOnComplaints(Ceremony c, Map<String, JsonNode> r1, Map<String, JsonNode> r2, Map<String, Keys> keys, int round) {
        abortOnComplaints(c, r1, r2, keys, round, r2);
    }

    /**
     * Public judgement of every complaint in a round: with the complainer's revealed transport key anyone decrypts the
     * disputed share. Bad share (or round-2 values not matching it) → the dealer is to blame; good share → the complainer.
     */
    private static void abortOnComplaints(Ceremony c, Map<String, JsonNode> r1, Map<String, JsonNode> r2, Map<String, Keys> keys,
                                          int round, Map<String, JsonNode> messages) {
        Map<String, String> blame = new LinkedHashMap<>();
        for (Member i : c.members()) {
            JsonNode msg = messages.get(i.bank());
            if (msg == null) continue;                  // not sent yet
            if (msg.path("ok").asBoolean(false)) continue;
            byte[] revealed;
            try {
                revealed = hex(msg, "transportPrivateKey");
                if (!java.util.Arrays.equals(Dkg.publicKey(revealed), keys.get(i.bank()).encryption())) throw new IllegalArgumentException();
            } catch (RuntimeException e) {
                blame.put(i.bank(), "complained in round " + round + " without revealing its real transport key");
                continue;
            }
            for (JsonNode accused : msg.path("complaints")) {
                Member j;
                try {
                    j = c.member(accused.asText());
                } catch (Stop s) {
                    blame.put(i.bank(), "complained about an unknown bank");
                    continue;
                }
                BigInteger[] st = receivedShare(c, r1, keys, revealed, j, i);
                boolean pedersenOk = st != null && Dkg.verifyPedersen(points(r1.get(j.bank()), "pedersen"), i.index(), st[0], st[1]);
                boolean feldmanOk = round < 3 || (st != null && Dkg.verifyFeldman(points(r2.get(j.bank()), "feldman"), i.index(), st[0]));
                if (!pedersenOk) blame.put(j.bank(), "sent " + i.bank() + " a share that does not match its own commitments");
                else if (!feldmanOk) blame.put(j.bank(), "published round-2 values that do not match the share it sent " + i.bank());
                else blame.put(i.bank(), "complained about a correct share from " + j.bank());
            }
        }
        if (!blame.isEmpty()) {
            StringBuilder sb = new StringBuilder("CEREMONY ABORTED. Checked publicly from the signed files:\n");
            blame.forEach((bank, why) -> sb.append("  ").append(bank).append(": ").append(why).append('\n'));
            sb.append("Start a new ceremony (dkg init in a new folder) without the bank(s) named. Every bank deletes this ceremony's state.");
            throw new Stop(4, sb.toString());
        }
    }

    // ---------------------------------------------------------------- reading signed rounds

    private static Map<String, JsonNode> readRound(Ceremony c, int round, Map<String, Keys> keys, String fp) throws IOException {
        return requireAll(c, round, readPresent(c, round, keys, fp));
    }

    private static Map<String, JsonNode> requireAll(Ceremony c, int round, Map<String, JsonNode> present) {
        List<String> missing = c.members().stream().map(Member::bank).filter(b -> !present.containsKey(b)).toList();
        if (!missing.isEmpty()) throw new Stop(3, "Waiting for the round " + round + " files of: " + String.join(", ", missing));
        return present;
    }

    /** The round files present so far, each checked (signature, session, key set, points). */
    private static Map<String, JsonNode> readPresent(Ceremony c, int round, Map<String, Keys> keys, String fp) throws IOException {
        Map<String, JsonNode> out = new LinkedHashMap<>();
        for (Member m : c.members()) {
            Path f = c.file("round" + round, m);
            if (!Files.exists(f)) continue;
            ObjectNode n = (ObjectNode) JSON.readTree(f.toFile());
            byte[] sig = HEX.parseHex(n.path("signature").asText(""));
            n.remove("signature");
            if (!Dkg.verifySignature(keys.get(m.bank()).signing(), JSON.writeValueAsBytes(n), sig)) {
                throw new Stop(4, f + " is not signed by " + m.bank() + "'s key: it was changed or forged. Stop the ceremony and investigate.");
            }
            if (n.path("round").asInt() != round || !c.sessionId().equals(n.path("sessionId").asText())
                    || !fp.equals(n.path("keys").asText()) || !m.bank().equals(n.path("bank").asText())) {
                throw new Stop(4, f + " belongs to another round, ceremony or key set.");
            }
            if (round == 1) checkPoints(n, "pedersen", c.threshold(), f);
            if (round == 2 && n.path("ok").asBoolean(false)) checkPoints(n, "feldman", c.threshold(), f);
            out.put(m.bank(), n);
        }
        return out;
    }

    private static void checkPoints(JsonNode n, String field, int threshold, Path f) {
        JsonNode a = n.path(field);
        if (!a.isArray() || a.size() != threshold) throw new Stop(4, f + ": " + field + " must hold " + threshold + " points.");
        for (JsonNode p : a) {
            if (!p.isTextual() || !Dkg.isValidPoint(parseHex(p.asText()))) throw new Stop(4, f + ": " + field + " holds an invalid point.");
        }
    }

    /** Decrypts the share dealer j sent to bank i, with i's transport private key. Null when it does not decrypt. */
    private static BigInteger[] receivedShare(Ceremony c, Map<String, JsonNode> r1, Map<String, Keys> keys, byte[] iPrivate, Member j, Member i) {
        try {
            byte[] sealed = B64D.decode(r1.get(j.bank()).path("shares").path(i.bank()).asText(""));
            return Dkg.decodePair(Dkg.open(iPrivate, keys.get(j.bank()).encryption(), context(c, j, i), sealed));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static byte[] context(Ceremony c, Member from, Member to) {
        return ("token-broker DKG share|" + c.sessionId() + "|" + from.bank() + "|" + to.bank()).getBytes(StandardCharsets.UTF_8);
    }

    private static ObjectNode header(Ceremony c, int round, Member me, String fp) {
        ObjectNode n = JSON.createObjectNode();
        n.put("round", round);
        n.put("sessionId", c.sessionId());
        n.put("bank", me.bank());
        n.put("keys", fp);
        return n;
    }

    private static void writeSigned(Path f, ObjectNode body, byte[] signingKey) throws IOException {
        byte[] sig = Dkg.sign(signingKey, JSON.writeValueAsBytes(body));
        body.put("signature", HEX.formatHex(sig));
        PRETTY.writeValue(f.toFile(), body);
    }

    private static Dkg.Dealing loadDealing(Ceremony c, Path state) throws IOException {
        Path f = state.resolve("dkg-" + c.sessionId() + "-dealing.json");
        if (!Files.exists(f)) throw new Stop(1, "No dealing in " + state + " for this ceremony (round 1 not run here, or already finished).");
        JsonNode n = JSON.readTree(f.toFile());
        int t = c.threshold();
        BigInteger[] a = new BigInteger[t], b = new BigInteger[t];
        for (int k = 0; k < t; k++) {
            a[k] = new BigInteger(n.path("a").path(k).asText(), 16);
            b[k] = new BigInteger(n.path("b").path(k).asText(), 16);
        }
        return new Dkg.Dealing(a, b);
    }

    private static List<byte[]> points(JsonNode n, String field) {
        List<byte[]> out = new ArrayList<>();
        for (JsonNode p : n.path(field)) out.add(parseHex(p.asText()));
        return out;
    }

    private static void writeSecret(Path f, JsonNode n) throws IOException {
        Files.createDirectories(f.getParent());
        PRETTY.writeValue(f.toFile(), n);
        restrict(f);
    }

    private static void restrict(Path f) throws IOException {
        try {
            Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // Windows: rely on the folder's ACL
        }
    }

    private static byte[] hex(JsonNode n, String field) {
        return parseHex(n.path(field).asText(""));
    }

    private static byte[] parseHex(String s) {
        try {
            return HEX.parseHex(s);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("not hex: " + s);
        }
    }

    private static String group(String hex) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < hex.length(); i += 4) sb.append(i == 0 ? "" : " ").append(hex, i, Math.min(hex.length(), i + 4));
        return sb.toString();
    }

    private static Path path(Map<String, String> opt, String name) {
        return Path.of(need(opt, name));
    }

    private static String need(Map<String, String> opt, String name) {
        String v = opt.get(name);
        if (v == null || v.isBlank()) throw new Stop(1, "Missing --" + name + "=...");
        return v;
    }

    private static int parseInt(String v, String name) {
        try {
            return Integer.parseInt(v);
        } catch (NumberFormatException | NullPointerException e) {
            throw new Stop(1, "--" + name + " must be a number.");
        }
    }

    private static int usage(String problem) {
        if (problem != null) System.err.println(problem);
        System.err.println("""
                Usage (distributed key generation: nobody ever holds the whole OPRF key):
                  dkg init   --dir=CEREMONY --threshold=T --member=BANK=https://share-url ...   coordinator, once
                  dkg keys   --dir=CEREMONY --bank=BANK --state=PRIVATE_DIR                     every bank
                  dkg round1 --dir=CEREMONY --bank=BANK --state=PRIVATE_DIR --confirm=FINGERPRINT
                  dkg round2 --dir=CEREMONY --bank=BANK --state=PRIVATE_DIR
                  dkg round3 --dir=CEREMONY --bank=BANK --state=PRIVATE_DIR
                  dkg finish --dir=CEREMONY                                                     anyone; writes shares.json
                Copy each bank's key-, round1-, round2- and round3- files into every bank's CEREMONY folder between steps.
                PRIVATE_DIR never leaves its bank. Exit codes: 0 done, 2 confirm the fingerprint, 3 waiting for files, 4 aborted.""");
        return 1;
    }
}
