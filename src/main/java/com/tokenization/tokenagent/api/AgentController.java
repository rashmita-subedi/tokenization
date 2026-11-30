package com.tokenization.tokenagent.api;

import com.tokenization.tokenagent.crypto.KeyProvider;
import com.tokenization.tokenagent.token.PiType;
import com.tokenization.tokenagent.token.TokenizationService;
import com.tokenization.tokenagent.token.TokenizationService.RevealDeniedException;
import com.tokenization.tokenagent.token.TokenizationService.TokenNotFoundException;
import com.tokenization.tokenagent.validation.PiValidator;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Bank-internal API (do not expose to central's network):
 *  POST /agent/tokenize               {type, value}          -> {token}
 *  POST /agent/reveal                 {token, purpose}       -> {value}   (step 5/6: action request + reveal at bank)
 *  POST /agent/admin/rotate/{type}                           -> new key version + re-encrypts vault rows
 */
@RestController
@RequestMapping("/agent")
public class AgentController {

    public record TokenizeRequest(PiType type, String value, String bankCode) {}

    public record RevealRequest(String token, String purpose) {}

    private final TokenizationService tokens;
    private final PiValidator validator;
    private final KeyProvider keys;

    public AgentController(TokenizationService tokens, PiValidator validator, KeyProvider keys) {
        this.tokens = tokens;
        this.validator = validator;
        this.keys = keys;
    }

    @PostMapping("/tokenize")
    public ResponseEntity<?> tokenize(@RequestBody TokenizeRequest req) {
        return validator.validate(req.type(), req.value(), req.bankCode())
                .<ResponseEntity<?>>map(msg -> ResponseEntity.badRequest().body(Map.of("message", msg)))
                .orElseGet(() -> ResponseEntity.ok(Map.of("token", tokens.tokenize(req.type(), req.value()))));
    }

    @PostMapping("/reveal")
    public Map<String, String> reveal(@RequestBody RevealRequest req,
                                      @RequestHeader(value = "X-Actor", defaultValue = "unknown") String actor) {
        return Map.of("token", req.token(), "value", tokens.reveal(req.token(), req.purpose(), actor));
    }

    @PostMapping("/admin/rotate/{type}")
    public Map<String, Object> rotate(@PathVariable PiType type) {
        int version = keys.rotate(type);
        int reEncrypted = tokens.reEncrypt(type, 500);
        return Map.of("type", type, "currentVersion", version, "reEncryptedRows", reEncrypted);
    }

    @ExceptionHandler(RevealDeniedException.class)
    public ResponseEntity<Map<String, String>> denied(RevealDeniedException e) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("message", e.getMessage()));
    }

    @ExceptionHandler(TokenNotFoundException.class)
    public ResponseEntity<Map<String, String>> notFound(TokenNotFoundException e) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", e.getMessage()));
    }
}
