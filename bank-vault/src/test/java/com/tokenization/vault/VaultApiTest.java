package com.tokenization.vault;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "vault.keys.local-file=target/test-keys-${random.uuid}.properties",
        "spring.datasource.url=jdbc:h2:mem:vaulttest;MODE=PostgreSQL;DB_CLOSE_DELAY=-1"})
class VaultApiTest {

    static final String TOKENIZER = "Bearer dev-tokenize-key-0000000000";
    static final String REVEALER = "Bearer dev-reveal-key-000000000000";
    static final String ADMIN = "Bearer dev-admin-key-00000000000000";

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate jdbc;

    private MvcResult call(MockHttpServletRequestBuilder b, String auth, String body, String actor) throws Exception {
        b.contentType(MediaType.APPLICATION_JSON);
        if (auth != null) b.header("Authorization", auth);
        if (actor != null) b.header("X-Actor", actor);
        if (body != null) b.content(body);
        return mvc.perform(b).andReturn();
    }

    private JsonNode body(MvcResult r) throws Exception {
        return json.readTree(r.getResponse().getContentAsString());
    }

    private String store(String type, String value) throws Exception {
        MvcResult r = call(post("/v1/tokens"), TOKENIZER, "{\"type\":\"" + type + "\",\"value\":\"" + value + "\"}", null);
        assertThat(r.getResponse().getStatus()).isIn(200, 201);
        return body(r).get("token").asText();
    }

    private MvcResult reveal(String token, String purpose, String auth, String actor) throws Exception {
        return call(post("/v1/reveal"), auth, "{\"token\":\"" + token + "\",\"purpose\":\"" + purpose + "\"}", actor);
    }

    private static String uniqueMobile() {
        return "98" + String.format("%08d", Math.abs(UUID.randomUUID().getMostSignificantBits()) % 100_000_000);
    }

    @Test
    void storeIsIdempotentAndTokenHasCentralFormat() throws Exception {
        String mobile = uniqueMobile();
        MvcResult first = call(post("/v1/tokens"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + mobile + "\"}", null);
        assertThat(first.getResponse().getStatus()).isEqualTo(201);
        String token = body(first).get("token").asText();
        assertThat(token).matches("^9[6-8][0-9]{8}$");

        MvcResult second = call(post("/v1/tokens"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + mobile + "\"}", null);
        assertThat(second.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(second).get("token").asText()).isEqualTo(token);

        String spaced = "+977 " + mobile.substring(0, 3) + "-" + mobile.substring(3);
        assertThat(store("MOBILE", spaced)).as("formatting variants map to the same token").isEqualTo(token);
    }

    @Test
    void authenticationAndRoles() throws Exception {
        assertThat(call(post("/v1/tokens"), null, "{}", null).getResponse().getStatus()).isEqualTo(401);
        assertThat(call(post("/v1/tokens"), "Bearer not-a-real-key-0000000000", "{}", null).getResponse().getStatus()).isEqualTo(401);
        // a TOKENIZE-only client cannot reveal; a REVEAL-only client cannot store; neither can use admin
        assertThat(reveal("9812345678", "LOAN_PROCESSING", TOKENIZER, "u1").getResponse().getStatus()).isEqualTo(403);
        assertThat(call(post("/v1/tokens"), REVEALER, "{\"type\":\"MOBILE\",\"value\":\"9812345678\"}", null).getResponse().getStatus()).isEqualTo(403);
        assertThat(call(get("/v1/admin/stats"), TOKENIZER, null, null).getResponse().getStatus()).isEqualTo(403);
    }

    @Test
    void revealReturnsValueAndNeedsActor() throws Exception {
        String mobile = uniqueMobile();
        String token = store("MOBILE", mobile);
        MvcResult ok = reveal(token, "LOAN_PROCESSING", REVEALER, "officer-1");
        assertThat(ok.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(ok).get("value").asText()).isEqualTo(mobile);

        MvcResult noActor = reveal(token, "LOAN_PROCESSING", REVEALER, null);
        assertThat(noActor.getResponse().getStatus()).isEqualTo(400);
        assertThat(body(noActor).at("/error/apiErrors/0/field").asText()).isEqualTo("X-Actor");
    }

    @Test
    void purposePolicy() throws Exception {
        String name = store("NAME", "Ram Bahadur " + UUID.randomUUID());
        String mobile = store("MOBILE", uniqueMobile());
        MvcResult unknown = reveal(mobile, "NOPE", REVEALER, "u");
        assertThat(unknown.getResponse().getStatus()).isEqualTo(403);
        assertThat(body(unknown).get("reason").asText()).isEqualTo("PURPOSE_NOT_ALLOWED");
        MvcResult wrongType = reveal(name, "SMS_NOTIFICATION", REVEALER, "u");
        assertThat(wrongType.getResponse().getStatus()).isEqualTo(403);
        assertThat(body(wrongType).get("reason").asText()).isEqualTo("TYPE_NOT_ALLOWED");
        assertThat(reveal("9800000000", "LOAN_PROCESSING", REVEALER, "u").getResponse().getStatus()).isEqualTo(404);
    }

    @Test
    void usageLimitPerTokenAndPurpose() throws Exception {
        String token = store("MOBILE", uniqueMobile());
        for (int i = 0; i < 5; i++) assertThat(reveal(token, "SMS_NOTIFICATION", REVEALER, "u").getResponse().getStatus()).isEqualTo(200);
        MvcResult sixth = reveal(token, "SMS_NOTIFICATION", REVEALER, "u");
        assertThat(sixth.getResponse().getStatus()).isEqualTo(429);
        assertThat(body(sixth).get("reason").asText()).isEqualTo("LIMIT_REACHED");
        // another purpose has its own budget
        assertThat(reveal(token, "LOAN_PROCESSING", REVEALER, "u").getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void validationErrorsNeverEchoTheValue() throws Exception {
        String secret = "SECRET-VALUE-" + "x".repeat(2000);
        MvcResult r = call(post("/v1/tokens"), TOKENIZER, "{\"type\":\"BOGUS\",\"value\":\"" + secret + "\"}", null);
        assertThat(r.getResponse().getStatus()).isEqualTo(400);
        assertThat(r.getResponse().getContentAsString()).doesNotContain("SECRET-VALUE");
        JsonNode b = body(r);
        assertThat(b.get("code").asInt()).isEqualTo(41);
        assertThat(b.at("/error/apiErrors").size()).isEqualTo(2);
        assertThat(call(post("/v1/tokens"), TOKENIZER, "{not json", null).getResponse().getStatus()).isEqualTo(400);
    }

    @Test
    void suppliedTokenIsHonouredAndProtected() throws Exception {
        String mobile = uniqueMobile();
        String chosen = "9" + (char) ('6' + 1) + String.format("%08d", Math.abs(UUID.randomUUID().getLeastSignificantBits()) % 100_000_000);
        MvcResult r = call(post("/v1/tokens"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + mobile + "\",\"token\":\"" + chosen + "\"}", null);
        assertThat(r.getResponse().getStatus()).isEqualTo(201);
        assertThat(body(r).get("token").asText()).isEqualTo(chosen);
        // the same token for a different value is refused; so is a different token for the same value
        MvcResult clash = call(post("/v1/tokens"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + uniqueMobile() + "\",\"token\":\"" + chosen + "\"}", null);
        assertThat(clash.getResponse().getStatus()).isEqualTo(409);
        MvcResult other = call(post("/v1/tokens"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + mobile + "\",\"token\":\"9611111111\"}", null);
        assertThat(other.getResponse().getStatus()).isEqualTo(409);
        // a token that does not have the type's shape is refused
        assertThat(call(post("/v1/tokens"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + uniqueMobile() + "\",\"token\":\"TKABCDEFGHIJKLMN\"}", null)
                .getResponse().getStatus()).isEqualTo(400);
    }

    @Test
    void lookupNeverCreates() throws Exception {
        String mobile = uniqueMobile();
        assertThat(call(post("/v1/lookup"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + mobile + "\"}", null).getResponse().getStatus()).isEqualTo(404);
        String token = store("MOBILE", mobile);
        MvcResult found = call(post("/v1/lookup"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + mobile + "\"}", null);
        assertThat(body(found).get("token").asText()).isEqualTo(token);
    }

    @Test
    void rotationAndReencryption() throws Exception {
        String mobile = uniqueMobile();
        String token = store("EMAIL", "rot" + mobile + "@example.com");
        int before = body(call(post("/v1/admin/keys/EMAIL/rotate"), ADMIN, null, null)).get("currentVersion").asInt();
        String later = store("EMAIL", "rot2" + mobile + "@example.com");

        assertThat(jdbc.queryForObject("SELECT key_version FROM pi_vault WHERE token = ?", Integer.class, token)).isLessThan(before);
        assertThat(jdbc.queryForObject("SELECT key_version FROM pi_vault WHERE token = ?", Integer.class, later)).isEqualTo(before);
        assertThat(body(reveal(token, "LOAN_PROCESSING", REVEALER, "u")).get("value").asText()).isEqualTo("rot" + mobile + "@example.com");

        JsonNode result = body(call(post("/v1/admin/keys/EMAIL/reencrypt"), ADMIN, "{\"max\":1000}", null));
        assertThat(result.get("remaining").asInt()).isZero();
        assertThat(jdbc.queryForObject("SELECT key_version FROM pi_vault WHERE token = ?", Integer.class, token)).isEqualTo(before);
        assertThat(body(reveal(token, "LOAN_PROCESSING", REVEALER, "u")).get("value").asText()).isEqualTo("rot" + mobile + "@example.com");
    }

    @Test
    void erasureRemovesValueAndMatchKey() throws Exception {
        String mobile = uniqueMobile();
        String token = store("MOBILE", mobile);
        assertThat(call(post("/v1/admin/purge"), ADMIN, "{\"token\":\"" + token + "\",\"reason\":\"customer request\"}", null).getResponse().getStatus()).isEqualTo(200);

        assertThat(reveal(token, "LOAN_PROCESSING", REVEALER, "u").getResponse().getStatus()).isEqualTo(410);
        assertThat(call(post("/v1/lookup"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + mobile + "\"}", null).getResponse().getStatus()).isEqualTo(404);
        assertThat(jdbc.queryForMap("SELECT match_key, ciphertext FROM pi_vault WHERE token = ?", token).values()).containsOnlyNulls();
        assertThat(store("MOBILE", mobile)).as("the same value after erasure gets a fresh token").isNotEqualTo(token);
        assertThat(call(post("/v1/admin/purge"), ADMIN, "{\"token\":\"9800000001\"}", null).getResponse().getStatus()).isEqualTo(404);
    }

    @Test
    void retentionPurge() throws Exception {
        String mobile = uniqueMobile();
        MvcResult r = call(post("/v1/tokens"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + mobile + "\",\"retentionDays\":30}", null);
        String token = body(r).get("token").asText();
        jdbc.update("UPDATE pi_vault SET retention_until = TIMESTAMPADD(DAY, -1, CURRENT_TIMESTAMP) WHERE token = ?", token);
        assertThat(body(call(post("/v1/admin/purge-expired"), ADMIN, null, null)).get("purged").asInt()).isGreaterThanOrEqualTo(1);
        assertThat(reveal(token, "LOAN_PROCESSING", REVEALER, "u").getResponse().getStatus()).isEqualTo(410);
    }

    @Test
    void ciphertextCannotBeMovedToAnotherToken() throws Exception {
        String a = store("MOBILE", uniqueMobile());
        String b = store("MOBILE", uniqueMobile());
        jdbc.update("UPDATE pi_vault SET iv = (SELECT iv FROM pi_vault WHERE token = ?), ciphertext = (SELECT ciphertext FROM pi_vault WHERE token = ?) WHERE token = ?", a, a, b);
        MvcResult r = reveal(b, "LOAN_PROCESSING", REVEALER, "u");
        assertThat(r.getResponse().getStatus()).isEqualTo(500);
        assertThat(r.getResponse().getContentAsString()).doesNotContain("Exception").doesNotContain("Decryption");
    }

    @Test
    void concurrentStoresOfOneValueGiveOneToken() throws Exception {
        String mobile = uniqueMobile();
        ExecutorService pool = Executors.newFixedThreadPool(12);
        List<Callable<String>> jobs = new ArrayList<>();
        for (int i = 0; i < 24; i++) jobs.add(() -> store("MOBILE", mobile));
        Set<String> tokens = new java.util.HashSet<>();
        for (Future<String> f : pool.invokeAll(jobs)) tokens.add(f.get());
        pool.shutdown();
        assertThat(tokens).hasSize(1);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM pi_vault WHERE token = ?", Integer.class, tokens.iterator().next())).isEqualTo(1);
    }

    @Test
    void auditChainDetectsEditsAndDeletes() throws Exception {
        store("MOBILE", uniqueMobile());
        assertThat(body(call(get("/v1/admin/audit/verify"), ADMIN, null, null)).get("valid").asBoolean()).isTrue();

        Long seq = jdbc.queryForObject("SELECT MAX(seq) - 1 FROM audit_log", Long.class);
        String original = jdbc.queryForObject("SELECT outcome FROM audit_log WHERE seq = ?", String.class, seq);
        jdbc.update("UPDATE audit_log SET outcome = 'FORGED' WHERE seq = ?", seq);
        JsonNode tampered = body(call(get("/v1/admin/audit/verify"), ADMIN, null, null));
        assertThat(tampered.get("valid").asBoolean()).isFalse();
        assertThat(tampered.get("firstBadSeq").asLong()).isEqualTo(seq);
        jdbc.update("UPDATE audit_log SET outcome = ? WHERE seq = ?", original, seq);
        assertThat(body(call(get("/v1/admin/audit/verify"), ADMIN, null, null)).get("valid").asBoolean()).isTrue();
    }

    @Test
    void auditNeverContainsValues() throws Exception {
        String mobile = uniqueMobile();
        String token = store("MOBILE", mobile);
        reveal(token, "LOAN_PROCESSING", REVEALER, "officer-7");
        Integer leaks = jdbc.queryForObject("SELECT COUNT(*) FROM audit_log WHERE detail LIKE ? OR actor LIKE ? OR token LIKE ?", Integer.class,
                "%" + mobile + "%", "%" + mobile + "%", "%" + mobile + "%");
        assertThat(leaks).isZero();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM audit_log WHERE token = ? AND action = 'REVEAL' AND actor = 'officer-7'", Integer.class, token)).isEqualTo(1);
    }

    private MvcResult storeWithGlobal(String value, String globalId) throws Exception {
        return call(post("/v1/tokens"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + value + "\",\"globalId\":\"" + globalId + "\"}", null);
    }

    @Test
    void globalCustomerIdIsKeptBesideTheBankTokenAndNeverChanges() throws Exception {
        String mobile = uniqueMobile(), global = unusedMobileToken();
        MvcResult first = storeWithGlobal(mobile, global);
        assertThat(first.getResponse().getStatus()).isEqualTo(201);
        String token = body(first).get("token").asText();
        assertThat(token).as("the bank token is its own random token, not the global id").isNotEqualTo(global).matches("^9[6-8][0-9]{8}$");
        assertThat(body(first).get("globalId").asText()).isEqualTo(global);

        JsonNode looked = body(call(post("/v1/lookup"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"+977 " + mobile + "\"}", null));
        assertThat(looked.get("token").asText()).isEqualTo(token);
        assertThat(looked.get("globalId").asText()).isEqualTo(global);

        assertThat(storeWithGlobal(mobile, global).getResponse().getStatus()).as("same again: idempotent").isEqualTo(200);
        MvcResult other = storeWithGlobal(mobile, unusedMobileToken());
        assertThat(other.getResponse().getStatus()).isEqualTo(409);
        assertThat(body(other).get("reason").asText()).isEqualTo("VALUE_HAS_OTHER_GLOBAL_ID");
        MvcResult taken = storeWithGlobal(uniqueMobile(), global);
        assertThat(body(taken).get("reason").asText()).as("one person per global id within a bank").isEqualTo("GLOBAL_ID_IN_USE");
        assertThat(storeWithGlobal(uniqueMobile(), "TKABCDEFGHIJKLMN").getResponse().getStatus()).isEqualTo(400);

        // erasure removes the global id too: it links the person across banks
        call(post("/v1/admin/purge"), ADMIN, "{\"token\":\"" + token + "\",\"reason\":\"customer request\"}", null);
        assertThat(jdbc.queryForObject("SELECT global_id FROM pi_vault WHERE token = ?", String.class, token)).isNull();
    }

    @Test
    void aValueStoredWithoutAGlobalIdGetsItLaterOnce() throws Exception {
        String mobile = uniqueMobile(), global = unusedMobileToken();
        String token = store("MOBILE", mobile);
        assertThat(body(call(post("/v1/lookup"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + mobile + "\"}", null)).has("globalId")).isFalse();
        MvcResult attached = storeWithGlobal(mobile, global);
        assertThat(attached.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(attached).get("token").asText()).as("the bank token does not change").isEqualTo(token);
        assertThat(body(attached).get("globalId").asText()).isEqualTo(global);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM audit_log WHERE token = ? AND action = 'GLOBAL_ID'", Integer.class, token)).isEqualTo(1);
    }

    private static String unusedMobileToken() {
        return "97" + String.format("%08d", Math.abs(UUID.randomUUID().getLeastSignificantBits()) % 100_000_000);
    }

    private MvcResult retoken(String token, String newToken, String auth) throws Exception {
        return call(post("/v1/admin/retoken"), auth, "{\"token\":\"" + token + "\",\"newToken\":\"" + newToken + "\"}", "backfill-run-1");
    }

    @Test
    void retokenMovesTheValueToTheNewTokenOnce() throws Exception {
        String mobile = uniqueMobile();
        String old = store("MOBILE", mobile);
        String global = unusedMobileToken();

        assertThat(retoken(old, global, TOKENIZER).getResponse().getStatus()).as("needs ADMIN").isEqualTo(403);
        MvcResult moved = retoken(old, global, ADMIN);
        assertThat(moved.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(moved).get("changed").asBoolean()).isTrue();

        assertThat(body(reveal(global, "LOAN_PROCESSING", REVEALER, "u")).get("value").asText()).isEqualTo(mobile);
        assertThat(reveal(old, "LOAN_PROCESSING", REVEALER, "u").getResponse().getStatus()).isEqualTo(404);
        assertThat(body(call(post("/v1/lookup"), TOKENIZER, "{\"type\":\"MOBILE\",\"value\":\"" + mobile + "\"}", null))
                .get("token").asText()).isEqualTo(global);
        assertThat(store("MOBILE", mobile)).as("storing the value again gives the new token").isEqualTo(global);

        // repeating the same move is a no-op, so an interrupted backfill can simply be run again
        MvcResult again = retoken(old, global, ADMIN);
        assertThat(again.getResponse().getStatus()).isEqualTo(200);
        assertThat(body(again).get("changed").asBoolean()).isFalse();

        // the old token is kept in the audit chain, so the old -> new mapping can be rebuilt
        assertThat(jdbc.queryForObject("SELECT detail FROM audit_log WHERE action = 'RETOKEN' AND token = ?", String.class, global))
                .isEqualTo("from " + old);
    }

    @Test
    void retokenRefusesATokenHeldByAnotherValueAndBadShapes() throws Exception {
        String a = store("MOBILE", uniqueMobile());
        String b = store("MOBILE", uniqueMobile());
        assertThat(body(retoken(a, b, ADMIN)).get("reason").asText()).isEqualTo("TOKEN_IN_USE");
        assertThat(retoken(a, "TKABCDEFGHIJKLMN", ADMIN).getResponse().getStatus()).isEqualTo(400);
        assertThat(retoken("9600000000", unusedMobileToken(), ADMIN).getResponse().getStatus()).isEqualTo(404);
    }

    @Test
    void listsActiveTokensInPagesWithoutValues() throws Exception {
        String mobile = uniqueMobile();
        String token = store("MOBILE", mobile);
        assertThat(call(get("/v1/admin/tokens/MOBILE"), TOKENIZER, null, null).getResponse().getStatus()).isEqualTo(403);

        List<String> all = new ArrayList<>();
        String after = null;
        do {
            JsonNode page = body(call(get("/v1/admin/tokens/MOBILE?limit=2" + (after == null ? "" : "&after=" + after)), ADMIN, null, null));
            page.get("tokens").forEach(t -> all.add(t.asText()));
            after = page.path("next").isTextual() ? page.get("next").asText() : null;
        } while (after != null);
        assertThat(all).contains(token).doesNotHaveDuplicates().isSorted();
        assertThat(String.join(",", all)).doesNotContain(mobile);
    }

    @Test
    void healthIsOpenAndUp() throws Exception {
        MvcResult r = mvc.perform(get("/actuator/health")).andReturn();
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
    }
}
