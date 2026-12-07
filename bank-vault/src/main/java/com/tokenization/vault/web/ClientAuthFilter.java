package com.tokenization.vault.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.vault.config.VaultProperties;
import com.tokenization.vault.config.VaultProperties.Client;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Guards every /v1/** call: a bearer key from a configured client, and a request no larger than the configured cap.
 * Health checks are outside /v1 and stay open. Run the vault behind mutual TLS as well (see EXPLAIN.md).
 */
@Component
public class ClientAuthFilter extends OncePerRequestFilter {

    public static final String CLIENT_ATTRIBUTE = "vault.client";
    private static final Pattern BEARER = Pattern.compile("^Bearer (\\S{20,200})$");

    private final Clients clients;
    private final ObjectMapper mapper;
    private final int maxRequestBytes;

    public ClientAuthFilter(Clients clients, ObjectMapper mapper, VaultProperties props) {
        this.clients = clients;
        this.mapper = mapper;
        this.maxRequestBytes = props.limits().maxRequestBytes();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/v1/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Matcher m = BEARER.matcher(request.getHeader("Authorization") == null ? "" : request.getHeader("Authorization"));
        Optional<Client> client = m.matches() ? clients.authenticate(m.group(1)) : Optional.empty();
        if (client.isEmpty()) {
            reject(response, HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "Missing or invalid credentials.");
            return;
        }
        if (request.getContentLengthLong() > maxRequestBytes) {
            reject(response, HttpStatus.PAYLOAD_TOO_LARGE, "REQUEST_TOO_LARGE", "Request body too large.");
            return;
        }
        request.setAttribute(CLIENT_ATTRIBUTE, client.get());
        chain.doFilter(request, response);
    }

    private void reject(HttpServletResponse response, HttpStatus status, String reason, String message) throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setHeader("Cache-Control", "no-store");
        if (status == HttpStatus.UNAUTHORIZED) response.setHeader("WWW-Authenticate", "Bearer");
        mapper.writeValue(response.getOutputStream(), ServerResponses.error(status, reason, message));
    }
}
