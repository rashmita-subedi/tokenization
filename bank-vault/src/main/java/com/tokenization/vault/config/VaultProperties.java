package com.tokenization.vault.config;

import com.tokenization.vault.domain.PiType;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Everything the operator configures, under {@code vault.*}. */
@ConfigurationProperties(prefix = "vault")
public record VaultProperties(String bankCode,
                              Keys keys,
                              List<Client> clients,
                              Map<String, Purpose> purposes,
                              Limits limits) {

    public enum Role { TOKENIZE, REVEAL, ADMIN }

    /** provider: "openbao" (production) or "local" (dev, and only when allowLocal=true). */
    public record Keys(String provider, @DefaultValue("false") boolean allowLocal, String localFile, OpenBao openbao) {}

    /**
     * @param token     an OpenBao token; or leave it blank and give tokenFile (a file the platform keeps renewed)
     * @param caCert    PEM file of the CA that signed OpenBao's certificate (blank = the JVM's default CAs)
     */
    public record OpenBao(String address, String token, @DefaultValue("secret") String mount,
                          @DefaultValue("bank-vault") String path,
                          @DefaultValue("5m") Duration cacheTtl, @DefaultValue("5s") Duration timeout,
                          String tokenFile, String caCert) {}

    /** A calling service. Authenticates with a bearer key; only the key's SHA-256 is configured here. */
    public record Client(String id, String keySha256, Set<Role> roles) {}

    /**
     * What a reveal purpose allows: which PI types, which client ids (empty = any client with the REVEAL role),
     * and how often one token may be revealed for it (maxPerToken per window, 0 = unlimited).
     */
    public record Purpose(Set<PiType> types, Set<String> clients, @DefaultValue("0") int maxPerToken,
                          @DefaultValue("1h") Duration window) {}

    public record Limits(@DefaultValue("1024") int maxValueLength, @DefaultValue("50") int maxBatch,
                         @DefaultValue("1000") int reencryptBatch, @DefaultValue("65536") int maxRequestBytes) {}

    public VaultProperties {
        if (clients == null) clients = List.of();
        if (purposes == null) purposes = Map.of();
        if (limits == null) limits = new Limits(1024, 50, 1000, 65536);
    }
}
