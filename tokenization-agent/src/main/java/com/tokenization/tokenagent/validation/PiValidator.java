package com.tokenization.tokenagent.validation;

import com.tokenization.tokenagent.config.AgentProperties;
import com.tokenization.tokenagent.token.PiType;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Optional;

/**
 * Validation of REAL PI happens here, at the bank, because the central module only ever sees tokens.
 * Returns an error message, or empty when the value is valid.
 */
@Component
public class PiValidator {

    private final AgentProperties.Validation cfg;

    public PiValidator(AgentProperties props) {
        this.cfg = props.validation();
    }

    public Optional<String> validate(PiType type, String rawValue, String bankCode) {
        String value = type.normalize(rawValue);
        return switch (type) {
            case MOBILE -> value.matches(mobileRegex(bankCode))
                    ? Optional.empty() : Optional.of("Please enter a valid mobile number.");
            case ACCOUNT -> value.matches(cfg.accountRegex())
                    ? Optional.empty() : Optional.of("Invalid account number");
            case EMAIL -> value.matches(cfg.emailRegex())
                    ? Optional.empty() : Optional.of("Invalid Email");
            case NAME -> value.length() > 255
                    ? Optional.of("Name should be less than 255 characters long") : Optional.empty();
            case TEXT -> value.length() > 255
                    ? Optional.of("Value should be less than 255 characters long") : Optional.empty();
        };
    }

    private String mobileRegex(String bankCode) {
        Map<String, String> byBank = cfg.mobileRegexByBank();
        if (bankCode != null && byBank != null && byBank.containsKey(bankCode)) return byBank.get(bankCode);
        return cfg.defaultMobileRegex();
    }
}
