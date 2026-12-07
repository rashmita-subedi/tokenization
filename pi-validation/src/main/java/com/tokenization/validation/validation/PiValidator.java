package com.tokenization.validation.validation;

import com.tokenization.validation.config.ValidationProperties;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Judges ONE value. Returns the error message, or empty when the value is valid.
 * All regexes are compiled once at startup; a missing or invalid one stops the service from starting.
 *
 * <pre>
 *   type     rule                                            message when it fails
 *   MOBILE   regex (per bank, else the default)              Please enter a valid mobile number.
 *   ACCOUNT  regex                                           Invalid account number
 *   EMAIL    regex                                           Invalid Email
 *   NAME     at most 255 characters                          Name should be less than 255 characters long
 *   TEXT     at most 255 characters                          Value should be less than 255 characters long
 * </pre>
 */
@Component
public class PiValidator {

    static final int MAX_TEXT_LENGTH = 255;

    private final Pattern defaultMobile;
    private final Map<String, Pattern> mobileByBank = new HashMap<>();   // keys upper-case
    private final Pattern account;
    private final Pattern email;

    public PiValidator(ValidationProperties cfg) {
        this.defaultMobile = compile("validation.default-mobile-regex", cfg.defaultMobileRegex());
        this.account = compile("validation.account-regex", cfg.accountRegex());
        this.email = compile("validation.email-regex", cfg.emailRegex());
        cfg.mobileRegexByBank().forEach((bank, regex) ->
                mobileByBank.put(bank.toUpperCase(Locale.ROOT), compile("validation.mobile-regex-by-bank." + bank, regex)));
    }

    public Optional<String> validate(PiType type, String rawValue, String bankCode) {
        String value = type.normalize(rawValue);
        boolean valid = switch (type) {
            case MOBILE -> mobileRule(bankCode).matcher(value).matches();
            case ACCOUNT -> account.matcher(value).matches();
            case EMAIL -> email.matcher(value).matches();
            case NAME, TEXT -> value.length() <= MAX_TEXT_LENGTH;
        };
        return valid ? Optional.empty() : Optional.of(type.message());
    }

    /** A bank can have its own mobile rule; any other bank (or none) gets the default. */
    private Pattern mobileRule(String bankCode) {
        if (bankCode == null) return defaultMobile;
        return mobileByBank.getOrDefault(bankCode.trim().toUpperCase(Locale.ROOT), defaultMobile);
    }

    private static Pattern compile(String property, String regex) {
        if (regex == null || regex.isBlank()) throw new IllegalStateException(property + " is required");
        try {
            return Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            throw new IllegalStateException(property + " is not a valid regex: " + e.getDescription(), e);
        }
    }
}
