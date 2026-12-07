package com.tokenization.validation.ops;

import com.tokenization.validation.config.CentralProperties;
import com.tokenization.validation.config.DeploymentProperties;
import com.tokenization.validation.config.DeploymentProperties.Upstream;
import com.tokenization.validation.config.ValidationProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Refuses to start an unsafe production configuration, listing every problem. This proxy forwards REAL PI unchanged,
 * so in a system that tokenizes PI it must sit in front of the bank's tokenization agent (upstream=AGENT), never in
 * front of central. Forwarding straight to central needs an explicit, deliberate allow-real-pi-to-central=true.
 */
@Component
public class ProductionGuard {

    private static final Logger log = LoggerFactory.getLogger(ProductionGuard.class);

    public ProductionGuard(DeploymentProperties deployment, CentralProperties central, ValidationProperties validation, Environment env) {
        List<String> problems = problems(deployment, central, validation, env);
        if (deployment.production()) {
            if (!problems.isEmpty()) {
                throw new IllegalStateException("Refusing to start in production mode:\n  - " + String.join("\n  - ", problems));
            }
            log.info("Production checks passed (upstream={})", deployment.upstream());
        } else if (!problems.isEmpty()) {
            log.warn("Development mode. Not fit for production because:\n  - {}", String.join("\n  - ", problems));
        }
        if (deployment.upstream() == Upstream.CENTRAL) {
            log.warn("upstream=CENTRAL: valid requests are forwarded to {} WITH REAL PI. Do not use this where PI is tokenized.", central.baseUrl());
        }
    }

    static List<String> problems(DeploymentProperties d, CentralProperties central, ValidationProperties v, Environment env) {
        List<String> p = new ArrayList<>();
        if (d.upstream() == Upstream.UNSET) {
            p.add("say what CENTRAL_BASE_URL points at: UPSTREAM=AGENT (the bank's tokenization agent) or UPSTREAM=CENTRAL");
        }
        if (d.upstream() == Upstream.CENTRAL && !d.allowRealPiToCentral()) {
            p.add("UPSTREAM=CENTRAL sends real PI to central, bypassing tokenization: point CENTRAL_BASE_URL at the tokenization agent "
                    + "(UPSTREAM=AGENT), or set ALLOW_REAL_PI_TO_CENTRAL=true if this system deliberately does not tokenize");
        }
        if (!env.getProperty("server.ssl.enabled", Boolean.class, false)) {
            p.add("TLS is off: set TLS_ENABLED=true and TLS_KEYSTORE (real PI would cross the network in clear)");
        }
        if (!central.baseUrl().toLowerCase(Locale.ROOT).startsWith("https://")) p.add("CENTRAL_BASE_URL must be https://");
        if (v.echoRejectedValue()) p.add("validation.echo-rejected-value must be false (it echoes real PI in error responses)");
        if (v.validateEndpointEnabled()) p.add("validation.validate-endpoint-enabled must be false (test/support environments only)");
        return p;
    }
}
