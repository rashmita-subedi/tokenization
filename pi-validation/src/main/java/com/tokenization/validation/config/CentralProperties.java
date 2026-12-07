package com.tokenization.validation.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.time.Duration;

/**
 * Where valid requests are forwarded: the unchanged customer-be (central).
 *
 * @param baseUrl        e.g. https://central.internal:8081. Required; a trailing slash is ignored.
 * @param sslBundle      name of a spring.ssl.bundle for mTLS, or blank for none
 * @param connectTimeout how long to wait to open a connection (short: if central is down, fail fast with 503)
 * @param readTimeout    how long to wait for central's answer (long: a slow loan operation must not be cut off)
 */
@ConfigurationProperties(prefix = "central")
public record CentralProperties(String baseUrl,
                                String sslBundle,
                                @DefaultValue("5s") Duration connectTimeout,
                                @DefaultValue("30s") Duration readTimeout) {

    public CentralProperties {
        if (baseUrl == null || baseUrl.isBlank())
            throw new IllegalStateException("central.base-url is required");
        baseUrl = baseUrl.strip().replaceAll("/+$", "");
    }
}
