package com.tokenization.validation.config;

import com.tokenization.validation.validation.PiType;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.util.unit.DataSize;

import java.util.List;
import java.util.Map;

/**
 * Everything under {@code validation.*} in application.yml. The values are checked once at startup by
 * {@link com.tokenization.validation.validation.PiValidator} and {@link com.tokenization.validation.validation.PayloadValidator}:
 * a missing or broken rule stops the service from starting instead of letting requests through unchecked.
 *
 * @param piFields                JSON field / query parameter name -> PI type. Matched case-insensitively. Must not be empty.
 * @param defaultMobileRegex      mobile rule for any bank without its own
 * @param mobileRegexByBank       bank code -> mobile rule. Bank codes are matched case-insensitively.
 * @param accountRegex            account number rule
 * @param emailRegex              email rule
 * @param echoRejectedValue       true = each field error carries the submitted value (real PI in the response).
 *                                Off by default.
 * @param maxBodySize             larger request bodies get 413 and are never read into memory or forwarded
 * @param validateEndpointEnabled true = expose POST /validate (check only, nothing forwarded). Off by default.
 * @param nonJsonPaths            Ant patterns (e.g. /v4/documents/**) whose non-JSON bodies (file uploads) are forwarded
 *                                without body validation. Every other path refuses a non-JSON body with 415.
 */
@ConfigurationProperties(prefix = "validation")
public record ValidationProperties(Map<String, PiType> piFields,
                                   String defaultMobileRegex,
                                   Map<String, String> mobileRegexByBank,
                                   String accountRegex,
                                   String emailRegex,
                                   @DefaultValue("false") boolean echoRejectedValue,
                                   @DefaultValue("1MB") DataSize maxBodySize,
                                   @DefaultValue("false") boolean validateEndpointEnabled,
                                   List<String> nonJsonPaths) {

    public ValidationProperties {
        mobileRegexByBank = mobileRegexByBank == null ? Map.of() : mobileRegexByBank;
        nonJsonPaths = nonJsonPaths == null ? List.of() : nonJsonPaths;
        if (maxBodySize == null) maxBodySize = DataSize.ofMegabytes(1);
    }
}
