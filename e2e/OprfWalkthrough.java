import com.tokenization.tokenbroker.client.ShareDirectory;
import com.tokenization.tokenbroker.client.Tls;
import com.tokenization.tokenbroker.oprf.MatchTokens;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.tokenization.tokenbroker.oprf.ThresholdOprf;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Manual walkthrough of the blinded (threshold) OPRF against a running "run-e2e.sh --threshold --keep" system. Does exactly
 * what a bank's agent does for a new mobile number, printing every intermediate value:
 *   normalise -> HashToCurve P -> blind B = r*P -> send only B -> share services answer k_i*B + proof -> verify proofs
 *   -> combine any 2 -> unblind -> match token -> the registry's global customer ID.
 * Then repeats it as the second bank with its own random r, and shows a tampered answer being caught.
 *
 *   java -cp <token-broker classes + cp.txt> OprfWalkthrough.java <workdir> "<mobile as typed>"
 * Environment (set by the PowerShell helper Oprf-Walkthrough): PW, REGISTRY, BROKER_KEY_SCB, BROKER_KEY_NIC,
 * SHARE_KEY_<service>_<bank> for service SCB/NIC/B3 and bank SCB/NIC.
 */
public class OprfWalkthrough {
    static final X9ECParameters EC = CustomNamedCurves.getByName("secp256r1");
    static final BigInteger N = EC.getN();
    static Path work;
    static ShareDirectory dir;
    static String pw;

    public static void main(String[] a) throws Exception {
        work = Path.of(a[0]);
        String typed = a.length > 1 ? a[1] : "+977 984-123-4567";
        if (typed.startsWith("@")) typed = Files.readString(Path.of(typed.substring(1))).trim();   // from the PowerShell helper
        pw = env("PW");
        dir = ShareDirectory.load(work.resolve("ceremony/shares.json"));

        title("STEP 1  Customer at SCB: the original mobile number");
        say("Typed by the customer:  " + typed);

        title("STEP 2  SCB normalises it (same rule as the agent: digits only, drop +977)");
        String digits = typed.trim().replaceAll("\\D", "");
        String norm = digits.length() == 13 && digits.startsWith("977") ? digits.substring(3) : digits;
        if (!norm.matches("^9[6-8][0-9]{8}$")) { say("Not a valid mobile number: the agent would answer 400 here. Stop."); return; }
        byte[] input = MatchTokens.oprfInput("MOBILE", norm);
        say("Normalised:             " + norm);
        say("OPRF input (type + 0x1F + value), hex: " + hex(input));

        Run scb = blindAndEvaluate("SCB", input, norm, true);

        title("STEP 9  The same person at NIC: NIC blinds with ITS OWN random r'");
        Run nic = blindAndEvaluate("NIC", input, norm, false);
        say("B  (SCB) = " + hex(scb.b).substring(0, 32) + "...");
        say("B' (NIC) = " + hex(nic.b).substring(0, 32) + "...   -> different: the share services cannot link the two requests");
        say("P is the same for both (only the banks know it):  r^-1*B == r'^-1*B'  ->  " + scb.p.equals(nic.p));
        say("Match token SCB = " + scb.matchToken);
        say("Match token NIC = " + nic.matchToken + "   -> " + (scb.matchToken.equals(nic.matchToken) ? "SAME" : "DIFFERENT (problem!)"));

        title("STEP 10  The registry turns the match token into the global customer ID (it holds NO key)");
        String issued = post(env("REGISTRY") + "/token/issue", env("BROKER_KEY_SCB"), "SCB",
                "{\"type\":\"MOBILE\",\"matchToken\":\"" + scb.matchToken + "\"}");
        say("Registry answer for SCB: " + issued);
        say("Compare with the agent:  c \"$SCB/agent/tokenize\" '{\"type\":\"MOBILE\",\"value\":\"" + norm + "\"}' -H \"Authorization: Bearer $AGENT_TOKENIZE_KEY\"");

        title("STEP 11  A dishonest share service is caught by its proof");
        Map.Entry<Integer, Answer> first = scb.answers.entrySet().iterator().next();
        byte[] forged = first.getValue().evaluation.clone();
        forged[10] ^= 0x01;                                             // change one bit of k_i*B
        boolean ok = verifyQuietly(dir.member(first.getKey()).orElseThrow().publicShare(), scb.request, forged, first.getValue().proof);
        say("Share " + first.getKey() + "'s answer with one bit changed -> proof check: " + (ok ? "VALID (problem!)" : "INVALID -> the agent refuses it"));

        title("DONE");
        say("What left the bank: only B (a random-looking curve point) and the match token. Never " + norm + ".");
        say("Check the share services' logs and audit for the number next (see MANUAL_TEST_PLAN.md part 6).");
    }

    record Answer(int status, byte[] evaluation, byte[] proof, String raw) { }
    record Run(ECPoint p, byte[] b, byte[] request, Map<Integer, Answer> answers, String matchToken) { }

    static Run blindAndEvaluate(String bank, byte[] input, String norm, boolean verbose) throws Exception {
        P256Oprf.Blinded bl = P256Oprf.blind(input);                   // the agent's own call: P = HashToCurve(input), B = r*P
        byte[] request = bl.request();
        byte[] bBytes = Arrays.copyOfRange(request, 2, request.length); // request = 2-byte length + compressed B
        ECPoint b = EC.getCurve().decodePoint(bBytes);
        ECPoint p = b.multiply(bl.blind().modInverse(N)).normalize();  // P = r^-1 * B (P itself never leaves the bank)

        if (verbose) {
            title("STEP 3  HashToCurve: the number becomes a point P on the P-256 curve (RFC 9380)");
            say("P (compressed, hex):    " + hex(p.getEncoded(true)));
            say("Same number -> same P at every bank. P is never sent anywhere.");

            title("STEP 4  Blinding: a fresh random secret r, then B = r x P");
            say("r (secret, stays in SCB's memory, new for every request): " + bl.blind().toString(16).substring(0, 16) + "...");
            say("B = r x P (compressed, hex): " + hex(bBytes));
            say("B looks random: without r nobody can get P back, so nobody can test guesses of the number against it.");
        }

        String body = "{\"type\":\"MOBILE\",\"blinded\":\"" + Base64.getEncoder().encodeToString(request) + "\"}";
        if (verbose) {
            title("STEP 5  Only B is sent. This is the complete request body to every share service:");
            say(body);
            say("Contains the number " + norm + "?  " + (body.contains(norm) ? "YES (problem!)" : "NO"));
            title("STEP 6  Each bank's share service computes its partial evaluation Z_i = k_i x B, with a proof");
        }

        Map<Integer, Answer> answers = new TreeMap<>();
        for (ShareDirectory.Member m : dir.members()) {
            String key = env("SHARE_KEY_" + m.bank() + "_" + bank);
            String raw;
            try { raw = post(m.url() + "/oprf/evaluate", key, bank, body); }
            catch (Exception e) { if (verbose) say("  share " + m.index() + " (" + m.bank() + "): unreachable"); continue; }
            int status = Integer.parseInt(raw.substring(raw.lastIndexOf("[HTTP ") + 6, raw.lastIndexOf(']')));
            if (status != 200) { if (verbose) say("  share " + m.index() + " (" + m.bank() + "): HTTP " + status + " " + raw); continue; }
            byte[] ev = Base64.getDecoder().decode(field(raw, "evaluation"));
            byte[] proof = Base64.getDecoder().decode(field(raw, "proof"));
            answers.put(m.index(), new Answer(status, ev, proof, raw));
            boolean valid = verifyQuietly(m.publicShare(), request, ev, proof);
            if (verbose) {
                say("  share " + m.index() + " (" + m.bank() + " service)  HTTP 200");
                say("     Z_" + m.index() + " = k_" + m.index() + " x B : " + hex(Arrays.copyOfRange(ev, 2, 35)).substring(0, 32) + "...");
                say("     proof checked against its public share Y_" + m.index() + " in shares.json: " + (valid ? "VALID" : "INVALID"));
            }
        }
        if (answers.size() < dir.threshold()) {
            say("Only " + answers.size() + " of the " + dir.threshold() + " needed answers: the agent answers 503 and sends nothing to Central.");
            System.exit(0);
        }

        List<Integer> idx = new ArrayList<>(answers.keySet());
        if (verbose) title("STEP 7  Combine ANY " + dir.threshold() + " answers into k x B (Lagrange); nobody ever had k itself");
        String combinedHex = null;
        for (int i = 0; i < idx.size(); i++) for (int j = i + 1; j < idx.size(); j++) {
            byte[] c = ThresholdOprf.combine(Map.of(idx.get(i), answers.get(idx.get(i)).evaluation, idx.get(j), answers.get(idx.get(j)).evaluation));
            String h = hex(Arrays.copyOfRange(c, 2, 35));
            if (verbose) say("  shares " + idx.get(i) + " + " + idx.get(j) + "  ->  k x B = " + h.substring(0, 32) + "...");
            if (combinedHex == null) combinedHex = h;
            else if (!combinedHex.equals(h)) say("  DIFFERENT result (problem!)");
        }
        byte[] combined = ThresholdOprf.combine(Map.of(idx.get(0), answers.get(idx.get(0)).evaluation, idx.get(1), answers.get(idx.get(1)).evaluation));

        byte[] out = P256Oprf.finalize(bl, combined);                  // unblind with r^-1, then hash
        String mt = MatchTokens.fromOutput(out);
        if (verbose) {
            title("STEP 8  SCB unblinds with its secret r:  r^-1 x (k x B) = k x P, then hashes it -> match token");
            say("Match token: " + mt + "   (the same at every bank for this number)");
        }
        return new Run(p, bBytes, request, answers, mt);
    }

    static boolean verifyQuietly(byte[] publicShare, byte[] request, byte[] ev, byte[] proof) {
        try { return ThresholdOprf.verify(publicShare, request, ev, proof); } catch (RuntimeException e) { return false; }
    }

    static String post(String url, String key, String bank, String body) throws Exception {
        HttpClient http = Tls.httpClient(Tls.mutual(work.resolve("pki/agent-" + bank.toLowerCase(Locale.ROOT) + ".p12"),
                pw.toCharArray(), work.resolve("pki/ca.pem"), null));
        HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create(url.replaceAll("(?<!:)//+", "/")))
                .header("Content-Type", "application/json").header("Authorization", "Bearer " + key)
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        return r.body() + " [HTTP " + r.statusCode() + "]";
    }

    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        if (!m.find()) throw new IllegalStateException("no " + name + " in " + json);
        return m.group(1);
    }

    static String env(String name) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) throw new IllegalStateException(name + " is not set: run Load-E2e first (threshold mode).");
        return v;
    }

    static String hex(byte[] b) { return HexFormat.of().formatHex(b); }
    static void title(String s) { System.out.println(); System.out.println("=== " + s); }
    static void say(String s) { System.out.println("    " + s); }
}
