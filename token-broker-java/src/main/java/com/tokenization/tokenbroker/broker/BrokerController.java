package com.tokenization.tokenbroker.broker;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.oprf.MatchTokens;
import com.tokenization.tokenbroker.oprf.P256Oprf;
import com.tokenization.tokenbroker.types.IdentifierType;
import com.tokenization.tokenbroker.types.IdentifierTypes;
import com.tokenization.tokenbroker.web.JsonBodies;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Neutral token broker. All JSON; a bank authenticates with its own API key.
 * <pre>
 *   POST /oprf/evaluate  { type, blinded }     -> { evaluation, type }  applies the secret OPRF key to a BLINDED value
 *                                                 share mode adds { index, proof }: this bank's share and its DLEQ proof
 *   POST /token/issue    { type, matchToken }  -> { token, created }    one random token per match token, same for every bank
 *   GET  /health                               -> { status, mode, registrySize | shareIndex }
 * </pre>
 * The broker never receives a real value, and stores no value and no key next to its registry. In threshold mode
 * (BROKER_MODE) a share service only evaluates (404 on /token/issue) and the registry only issues (404 on
 * /oprf/evaluate), holding no key.
 */
@RestController
public class BrokerController {

    public static final String BANK_ATTRIBUTE = BrokerController.class.getName() + ".bank";
    static final int MAX_BODY = 4096;
    private static final Pattern BASE64 = Pattern.compile("^[A-Za-z0-9+/]+={0,2}$");

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Evaluated(String evaluation, String type, Integer index, String proof) { }

    private final BankDirectory banks;
    private final OprfRole role;
    private final TokenRegistry registry;
    private final IdentifierTypes types;
    private final RateLimiter limiter;
    private final ObjectMapper mapper;

    public BrokerController(BankDirectory banks, OprfRole role, TokenRegistry registry, IdentifierTypes types,
                            RateLimiter limiter, ObjectMapper mapper) {
        this.banks = banks;
        this.role = role;
        this.registry = registry;
        this.types = types;
        this.limiter = limiter;
        this.mapper = mapper;
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "UP");
        out.put("mode", role.mode().name().toLowerCase(java.util.Locale.ROOT));
        if (role.issues()) out.put("registrySize", registry.size());
        if (role.mode() == OprfRole.Mode.SHARE) out.put("shareIndex", role.shareIndex());
        return out;
    }

    @PostMapping("/oprf/evaluate")
    public Evaluated evaluate(HttpServletRequest request) {
        if (!role.evaluates()) throw new ApiException(404, "This broker is the token registry; OPRF evaluation is done by the banks' share services.");
        BankDirectory.Bank bank = authenticate(request);
        JsonNode body = JsonBodies.read(request, MAX_BODY, mapper);
        IdentifierType type = types.require(JsonBodies.text(body, "type"));
        rateLimit(bank, "evaluate");
        String blinded = JsonBodies.text(body, "blinded");
        byte[] bytes = null;
        if (blinded != null && BASE64.matcher(blinded).matches()) {
            try {
                bytes = Base64.getDecoder().decode(blinded);
            } catch (IllegalArgumentException ignored) {
                // falls through to the length error
            }
        }
        if (bytes == null || bytes.length != P256Oprf.EVALUATION_REQUEST_BYTES) {
            throw ApiException.invalid("blinded", "blinded must be a base64 encoded OPRF evaluation request of 35 bytes");
        }
        byte[] evaluation;
        try {
            evaluation = role.server().blindEvaluate(bytes);
        } catch (IllegalArgumentException e) {
            throw ApiException.invalid("blinded", "blinded is not a valid curve point");
        }
        Base64.Encoder b64 = Base64.getEncoder();
        if (role.mode() == OprfRole.Mode.SHARE) {
            return new Evaluated(b64.encodeToString(evaluation), type.name(), role.shareIndex(),
                    b64.encodeToString(role.server().prove(bytes, evaluation)));
        }
        return new Evaluated(b64.encodeToString(evaluation), type.name(), null, null);
    }

    @PostMapping("/token/issue")
    public TokenRegistry.Issued issue(HttpServletRequest request) {
        if (!role.issues()) throw new ApiException(404, "This is a share service; tokens are issued by the token registry.");
        BankDirectory.Bank bank = authenticate(request);
        JsonNode body = JsonBodies.read(request, MAX_BODY, mapper);
        IdentifierType type = types.require(JsonBodies.text(body, "type"));
        rateLimit(bank, "issue");
        String matchToken = JsonBodies.text(body, "matchToken");
        if (!MatchTokens.isValid(matchToken)) {
            throw ApiException.invalid("matchToken", "matchToken must be mt_ followed by 32 lowercase hex characters");
        }
        return registry.issue(type, matchToken, bank.code(), bank.dailyIssueCap());
    }

    private BankDirectory.Bank authenticate(HttpServletRequest request) {
        BankDirectory.Bank bank = banks.authenticate(request.getHeader(HttpHeaders.AUTHORIZATION),
                (java.security.cert.X509Certificate[]) request.getAttribute("jakarta.servlet.request.X509Certificate"));
        request.setAttribute(BANK_ATTRIBUTE, bank.code());
        return bank;
    }

    private void rateLimit(BankDirectory.Bank bank, String action) {
        long wait = limiter.take(bank.code() + "|" + action, bank.ratePerMinute());
        if (wait > 0) throw new ApiException(429, "Rate limit exceeded.").withHeader("Retry-After", String.valueOf(wait));
    }
}
