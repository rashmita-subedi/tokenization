package com.tokenization.validation.config;

import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.ClientHttpRequestFactorySettings;
import org.springframework.boot.http.client.ClientHttpRequestFactorySettings.Redirects;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestClient;

/**
 * Outbound client to central. Uses mTLS when central.ssl-bundle is set.
 * Requests are sent once: no retries and no redirects, so a payment or loan request is never sent twice or to
 * another address. A 3xx from central goes back to the client unchanged.
 */
@Configuration
public class CentralClientConfig {

    @Bean
    public RestClient centralRestClient(CentralProperties central, SslBundles sslBundles) {
        ClientHttpRequestFactorySettings settings = ClientHttpRequestFactorySettings.defaults()
                .withConnectTimeout(central.connectTimeout())
                .withReadTimeout(central.readTimeout())
                .withRedirects(Redirects.DONT_FOLLOW);
        if (central.sslBundle() != null && !central.sslBundle().isBlank())
            settings = settings.withSslBundle(sslBundles.getBundle(central.sslBundle()));

        return RestClient.builder()
                .requestFactory(ClientHttpRequestFactoryBuilder.detect().build(settings))
                // Pass central's 4xx/5xx through instead of throwing.
                .defaultStatusHandler(status -> true, (req, res) -> { })
                .build();
    }
}
