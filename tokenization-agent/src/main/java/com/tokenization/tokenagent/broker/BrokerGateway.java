package com.tokenization.tokenagent.broker;

import com.tokenization.tokenagent.config.AgentProperties;
import com.tokenization.tokenagent.config.OutboundTls;
import com.tokenization.tokenagent.token.PiType;
import com.tokenization.tokenagent.token.TokenErrors.UpstreamException;
import com.tokenization.tokenbroker.client.BrokerClient;
import com.tokenization.tokenbroker.client.ShareDirectory;
import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.types.IdentifierTypes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.net.ssl.SSLContext;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.Set;

/**
 * Cross-bank matching. For the configured PI types, a value the bank has never stored gets the token broker's global
 * token: every bank derives the same token for the same (normalized) value, without the broker or central seeing it.
 * The real value never leaves the bank; only a blinded curve point and a match token are sent.
 */
@Component
public class BrokerGateway {

    private static final Logger log = LoggerFactory.getLogger(BrokerGateway.class);

    private final BrokerClient client;      // null when the broker is not enabled
    private final Set<PiType> types;

    public BrokerGateway(AgentProperties props) {
        AgentProperties.Broker cfg = props.broker();
        if (!cfg.enabled()) {
            this.client = null;
            this.types = Set.of();
            return;
        }
        if (AgentProperties.isBlank(cfg.url())) throw new IllegalStateException("agent.broker.url (BROKER_URL) is required when the broker is enabled");
        if (AgentProperties.isBlank(cfg.apiKey())) throw new IllegalStateException("agent.broker.api-key (BROKER_API_KEY) is required when the broker is enabled");
        OutboundTls.requireSecureUrl("agent.broker.url", cfg.url());

        IdentifierTypes brokerTypes = IdentifierTypes.load(cfg.typesFile());
        for (PiType t : cfg.types()) {
            if (!brokerTypes.all().containsKey(t.name())) {
                throw new IllegalStateException("agent.broker.types contains " + t + ", which the broker's identifier types do not define");
            }
        }
        SSLContext ssl = OutboundTls.context(cfg.tls());
        this.types = cfg.types().isEmpty() ? Set.of() : EnumSet.copyOf(cfg.types());
        if (cfg.threshold()) {
            // Threshold OPRF: the key is split among the banks' share services; BROKER_URL is the token registry (no key).
            ShareDirectory shares;
            try {
                shares = ShareDirectory.load(Path.of(cfg.sharesFile()));
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException("agent.broker.shares-file (BROKER_SHARES_FILE): " + e.getMessage(), e);
            }
            for (ShareDirectory.Member m : shares.members()) OutboundTls.requireSecureUrl("share service " + m.bank(), m.url());
            try {
                this.client = BrokerClient.threshold(cfg.url(), cfg.apiKey(), brokerTypes, shares, cfg.shareApiKeyMap(), ssl);
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException("BROKER_SHARE_API_KEYS: " + e.getMessage(), e);
            }
            this.client.onWarning(log::warn);
            log.info("Cross-bank matching on for {}: threshold OPRF, any {} of {} share services ({}), key fingerprint {}, registry {}",
                    this.types, shares.threshold(), shares.members().size(),
                    String.join(", ", shares.members().stream().map(ShareDirectory.Member::bank).toList()),
                    shares.fingerprint().substring(0, 16), cfg.url());
        } else {
            this.client = ssl == null ? new BrokerClient(cfg.url(), cfg.apiKey(), brokerTypes)
                    : new BrokerClient(cfg.url(), cfg.apiKey(), brokerTypes, ssl);
            log.info("Cross-bank matching on for {} via {}", this.types, cfg.url());
        }
    }

    public boolean handles(PiType type) {
        return client != null && types.contains(type);
    }

    /**
     * @param normalizedValue the value in the agent's canonical form ({@link PiType#normalize}), already validated
     * @throws UpstreamException 503 when the broker is busy or unreachable, 502 for an integration fault
     */
    public String globalCustomerId(PiType type, String normalizedValue) {
        try {
            return client.globalToken(type.name(), normalizedValue).token();
        } catch (ApiException e) {
            int status = e.status() == 429 || e.status() == 503 ? 503 : 502;
            if (e.status() == 400) {
                // The agent's rules accepted the value but the broker's pattern did not: the two must be aligned.
                log.error("The token broker's {} pattern rejected a value the agent accepted; align agent.validation with the broker's types", type);
            } else {
                log.error("Token broker failed for {}: {} {}", type, e.status(), e.getMessage());
            }
            throw new UpstreamException(status, status == 503 ? "Token broker is unavailable." : "Token broker integration error.", e);
        }
    }
}
