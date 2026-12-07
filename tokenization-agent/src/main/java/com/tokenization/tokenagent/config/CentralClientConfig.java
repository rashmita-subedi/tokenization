package com.tokenization.tokenagent.config;

import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.ClientHttpRequestFactorySettings;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestClient;

/** Outbound client to the central module. Uses mTLS when agent.central.ssl-bundle is set. */
@Configuration
public class CentralClientConfig {

    @Bean
    public RestClient centralRestClient(AgentProperties props, SslBundles sslBundles) {
        AgentProperties.Central central = props.central();
        ClientHttpRequestFactorySettings settings = ClientHttpRequestFactorySettings.defaults()
                .withConnectTimeout(central.timeout())
                .withReadTimeout(central.timeout());
        if (central.sslBundle() != null && !central.sslBundle().isBlank())
            settings = settings.withSslBundle(sslBundles.getBundle(central.sslBundle()));

        return RestClient.builder()
                .baseUrl(central.baseUrl())
                .requestFactory(ClientHttpRequestFactoryBuilder.detect().build(settings))
                // Let the proxy pass central's 4xx/5xx through unchanged instead of throwing.
                .defaultStatusHandler(status -> true, (req, res) -> { })
                .build();
    }
}
