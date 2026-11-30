package com.tokenization.tokenagent.config;

import com.tokenization.tokenagent.token.PiType;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

@ConfigurationProperties(prefix = "agent")
public record AgentProperties(Central central,
                              Map<String, PiType> piFields,
                              Validation validation,
                              Reveal reveal,
                              Keys keys) {

    public record Central(String baseUrl, String sslBundle, @DefaultValue("30s") Duration timeout) {}

    public record Validation(String defaultMobileRegex,
                             Map<String, String> mobileRegexByBank,
                             String accountRegex,
                             String emailRegex) {}

    public record Reveal(boolean onResponses, Set<String> allowedPurposes) {}

    public record Keys(@DefaultValue("local") String provider, String localFile, OpenBao openbao) {}

    public record OpenBao(String address, String token, String mount, String path,
                          @DefaultValue("5m") Duration cacheTtl) {}

    /** PI field lookup, case-insensitive. */
    public PiType piTypeOf(String fieldName) {
        return piFieldIndex().get(fieldName.toLowerCase(Locale.ROOT));
    }

    private Map<String, PiType> piFieldIndex() {
        Map<String, PiType> index = new TreeMap<>();
        if (piFields != null) piFields.forEach((k, v) -> index.put(k.toLowerCase(Locale.ROOT), v));
        return index;
    }
}
