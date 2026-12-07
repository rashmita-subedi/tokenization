package com.tokenization.validation.web;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;

/**
 * {@code POST /validate}: runs exactly the proxy's checks ({@link RequestGuard}) and answers, without forwarding.
 * For testing and support only, so it is OFF unless {@code validation.validate-endpoint-enabled=true}.
 * When off, the path answers 404.
 */
@RestController
@ConditionalOnProperty(prefix = "validation", name = "validate-endpoint-enabled", havingValue = "true")
public class ValidationController {

    private final RequestGuard guard;

    public ValidationController(RequestGuard guard) {
        this.guard = guard;
    }

    @PostMapping("/validate")
    public ResponseEntity<byte[]> validate(HttpServletRequest request) throws IOException {
        byte[] body = guard.readBody(request);
        return guard.check(request, body, true)
                .orElse(guard.respond(HttpStatus.OK, ServerResponses.valid()));
    }
}
