package com.foneloan.tokenagent.config;

import com.foneloan.tokenagent.token.PiType;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Everything under {@code agent.*}.
 *
 * <ul>
 *   <li>{@code production}: refuse to start unless TLS, mTLS, the remote bank vault and the broker are all configured
 *       (see {@code ops.ProductionGuard}).</li>
 *   <li>{@code clients}: who may call {@code /agent/**}, by API key (only the key's SHA-256 is configured) and role.</li>
 *   <li>{@code vault}: {@code embedded} (H2 next to the agent, development only) or {@code remote} (foneloan-bank-vault).</li>
 *   <li>{@code broker}: cross-bank matching. When enabled, new values of {@code broker.types} get the broker's global
 *       token instead of a bank-local random one, so every bank sends the same token to central for the same person.</li>
 * </ul>
 */
@ConfigurationProperties(prefix = "agent")
public record AgentProperties(@DefaultValue("false") boolean production,
                              Central central,
                              Map<String, PiType> piFields,
                              Validation validation,
                              Reveal reveal,
                              Keys keys,
                              Vault vault,
                              Broker broker,
                              List<Client> clients,
                              List<String> nonJsonPaths) {

    public enum Role { TOKENIZE, REVEAL, ADMIN }

    public record Central(String baseUrl, String sslBundle, @DefaultValue("30s") Duration timeout) {}

    public record Validation(String defaultMobileRegex,
                             Map<String, String> mobileRegexByBank,
                             String accountRegex,
                             String emailRegex) {}

    public record Reveal(boolean onResponses, Set<String> allowedPurposes) {}

    public record Keys(@DefaultValue("local") String provider, String localFile, OpenBao openbao) {}

    public record OpenBao(String address, String token, String mount, String path,
                          @DefaultValue("5m") Duration cacheTtl) {}

    /** A caller of /agent/**. Authenticates with "Authorization: Bearer <key>"; only the key's SHA-256 is configured. */
    public record Client(String id, String keySha256, Set<Role> roles) {}

    /**
     * Client-side TLS files for an outbound connection. keyStore (PKCS#12) is this agent's certificate for mTLS;
     * trustStore (PKCS#12, JKS or a PEM file of CA certificates) is what to trust; blank = the JVM's default CAs.
     */
    public record TlsFiles(String keyStore, String keyStorePassword, String trustStore, String trustStorePassword) {
        public boolean hasKeyStore() { return !isBlank(keyStore); }
        public boolean hasTrustStore() { return !isBlank(trustStore); }
    }

    /**
     * @param mode            embedded | remote
     * @param url             the bank vault, e.g. https://vault.bank.local:8093 (remote mode)
     * @param apiKey          the agent's vault key (roles TOKENIZE and REVEAL)
     * @param adminApiKey     a vault ADMIN key, needed only by the backfill command
     * @param responsePurpose reveal purpose used for tokens found in central's responses
     * @param backfillPurpose reveal purpose used by the backfill command
     */
    public record Vault(@DefaultValue("embedded") String mode, String url, String apiKey, String adminApiKey,
                        @DefaultValue("CLIENT_RESPONSE") String responsePurpose,
                        @DefaultValue("BACKFILL") String backfillPurpose,
                        @DefaultValue("10s") Duration timeout, TlsFiles tls) {
        public boolean remote() { return "remote".equalsIgnoreCase(mode); }
    }

    /**
     * @param types     PI types that get the broker's global token (the broker must define a type of the same name)
     * @param typesFile the broker's identifier-type file; blank = the copy bundled with the client library
     */
    public record Broker(@DefaultValue("false") boolean enabled, String url, String apiKey,
                         @DefaultValue("MOBILE") Set<PiType> types, String typesFile, TlsFiles tls) {}

    public AgentProperties {
        if (vault == null) vault = new Vault("embedded", null, null, null, "CLIENT_RESPONSE", "BACKFILL", Duration.ofSeconds(10), null);
        if (broker == null) broker = new Broker(false, null, null, Set.of(PiType.MOBILE), null, null);
        if (clients == null) clients = List.of();
        if (nonJsonPaths == null) nonJsonPaths = List.of();
    }

    /** PI field lookup, case-insensitive. */
    public PiType piTypeOf(String fieldName) {
        return piFieldIndex().get(fieldName.toLowerCase(Locale.ROOT));
    }

    private Map<String, PiType> piFieldIndex() {
        Map<String, PiType> index = new TreeMap<>();
        if (piFields != null) piFields.forEach((k, v) -> index.put(k.toLowerCase(Locale.ROOT), v));
        return index;
    }

    public static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
