package com.tokenization.tokenbroker.broker;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/** One audit row per broker call: time, bank (if authenticated), "METHOD /path", status. Never any request data. */
@Component
public class AuditFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(AuditFilter.class);

    private final TokenRegistry registry;

    public AuditFilter(TokenRegistry registry) {
        this.registry = registry;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return "GET".equals(request.getMethod()) && "/health".equals(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        try {
            chain.doFilter(request, response);
        } finally {
            try {
                registry.audit((String) request.getAttribute(BrokerController.BANK_ATTRIBUTE),
                        request.getMethod() + " " + request.getRequestURI(), response.getStatus());
            } catch (RuntimeException e) {
                log.error("audit write failed: {}", e.getClass().getName());   // must not mask the real answer
            }
        }
    }
}
