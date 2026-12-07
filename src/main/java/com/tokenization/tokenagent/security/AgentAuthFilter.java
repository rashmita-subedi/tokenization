package com.tokenization.tokenagent.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.tokenagent.config.AgentProperties.Client;
import com.tokenization.tokenagent.proxy.ServerResponses;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Every /agent/** call needs "Authorization: Bearer <key>" of a configured client (agent.clients). The roles are checked
 * by the controller. The proxy paths (/v1/**, /v4/**, ...) keep central's own authentication headers untouched; protect
 * them with mTLS (TLS_CLIENT_AUTH=need), which production mode requires.
 */
@Component
public class AgentAuthFilter extends OncePerRequestFilter {

    public static final String CLIENT_ATTRIBUTE = "agent.client";
    private static final Pattern BEARER = Pattern.compile("^Bearer (\\S{20,200})$");
    private static final Logger log = LoggerFactory.getLogger(AgentAuthFilter.class);

    private final ApiClients clients;
    private final ObjectMapper mapper;

    public AgentAuthFilter(ApiClients clients, ObjectMapper mapper) {
        this.clients = clients;
        this.mapper = mapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String uri = request.getRequestURI();
        return !(uri.equals("/agent") || uri.startsWith("/agent/"));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        Matcher m = BEARER.matcher(header == null ? "" : header);
        Optional<Client> client = m.matches() ? clients.authenticate(m.group(1)) : Optional.empty();
        if (client.isEmpty()) {
            log.warn("Rejected {} {}: missing or invalid API key", request.getMethod(), request.getRequestURI());
            response.setStatus(HttpStatus.UNAUTHORIZED.value());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setHeader("WWW-Authenticate", "Bearer");
            response.setHeader("Cache-Control", "no-store");
            mapper.writeValue(response.getOutputStream(),
                    ServerResponses.clientError(HttpStatus.UNAUTHORIZED, "Missing or invalid credentials."));
            return;
        }
        request.setAttribute(CLIENT_ATTRIBUTE, client.get());
        response.setHeader("Cache-Control", "no-store");      // revealed values must not be cached anywhere
        chain.doFilter(request, response);
    }
}
