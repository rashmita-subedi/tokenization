package com.tokenization.validation.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Where this proxy sits in the system, under {@code deployment.*}.
 *
 * @param production           refuse to start with an unsafe configuration (see ops.ProductionGuard)
 * @param upstream             what central.base-url points at: AGENT (the bank's tokenization agent: the request is
 *                             validated here, then tokenized by the agent before it leaves the bank) or CENTRAL
 *                             (customer-be directly: central receives the REAL PI)
 * @param allowRealPiToCentral must be true, deliberately, for upstream=CENTRAL in production. Leave false wherever PI
 *                             tokenization is in use: forwarding to central directly would bypass it.
 */
@ConfigurationProperties(prefix = "deployment")
public record DeploymentProperties(@DefaultValue("false") boolean production,
                                   @DefaultValue("UNSET") Upstream upstream,
                                   @DefaultValue("false") boolean allowRealPiToCentral) {

    public enum Upstream { UNSET, AGENT, CENTRAL }
}
