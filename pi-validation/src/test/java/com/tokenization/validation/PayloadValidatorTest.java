package com.tokenization.validation;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.validation.config.ValidationProperties;
import com.tokenization.validation.validation.PayloadValidator;
import com.tokenization.validation.validation.PiType;
import com.tokenization.validation.validation.PiValidator;
import com.tokenization.validation.web.ServerResponses.FieldError;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The rules on their own, no Spring and no HTTP: JSON text in, field errors out. */
class PayloadValidatorTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static final ValidationProperties RULES = new ValidationProperties(
            Map.ofEntries(
                    Map.entry("customerNumber", PiType.MOBILE), Map.entry("mobileNumber", PiType.MOBILE),
                    Map.entry("accountNumber", PiType.ACCOUNT), Map.entry("accountName", PiType.NAME),
                    Map.entry("firstName", PiType.NAME), Map.entry("email", PiType.EMAIL), Map.entry("address", PiType.TEXT)),
            "^9[6-8][0-9]{8}$",
            Map.of("STRICTBANK", "^98[0-9]{8}$"),            // a bank that only accepts 98xxxxxxxx
            "^[a-zA-Z0-9-]{1,30}$",
            "^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$",
            true, null, false, null);

    private final PayloadValidator validator = new PayloadValidator(RULES, new PiValidator(RULES));

    private List<FieldError> check(String json) throws Exception {
        return validator.validate(JSON.readTree(json), null);
    }

    private List<FieldError> check(String json, String bankHeader) throws Exception {
        return validator.validate(JSON.readTree(json), bankHeader);
    }

    // ---- the agent's TESTING.md cases 4.1 to 4.7 ----

    @Test
    void mobileTooLong() throws Exception {                                   // 4.1
        assertThat(check("{\"customerNumber\":\"98765004517\"}"))
                .containsExactly(new FieldError("customerNumber", "98765004517", "Please enter a valid mobile number."));
    }

    @Test
    void mobileWrongPrefix() throws Exception {                               // 4.2 (must start 96/97/98)
        assertThat(check("{\"customerNumber\":\"9545567548\"}")).extracting(FieldError::message)
                .containsExactly("Please enter a valid mobile number.");
    }

    @Test
    void invalidAccountEmailAndLongName() throws Exception {                  // 4.3, 4.4, 4.5
        assertThat(check("{\"accountNumber\":\"ACC#12!\"}")).extracting(FieldError::message).containsExactly("Invalid account number");
        assertThat(check("{\"email\":\"john@x\"}")).extracting(FieldError::message).containsExactly("Invalid Email");
        assertThat(check("{\"firstName\":\"" + "A".repeat(256) + "\"}")).extracting(FieldError::message)
                .containsExactly("Name should be less than 255 characters long");
        assertThat(check("{\"firstName\":\"" + "A".repeat(255) + "\"}")).isEmpty();                  // 255 is still fine
        assertThat(check("{\"address\":\"" + "K".repeat(256) + "\"}")).extracting(FieldError::message)
                .containsExactly("Value should be less than 255 characters long");
    }

    @Test
    void severalErrorsAreAllReported() throws Exception {                     // 4.6
        assertThat(check("{\"customerNumber\":\"1\",\"email\":\"bad\",\"accountNumber\":\"#\"}"))
                .extracting(FieldError::field).containsExactlyInAnyOrder("customerNumber", "email", "accountNumber");
    }

    @Test
    void nestedFieldsAndArraysGetTheirFullPath() throws Exception {           // 4.7
        assertThat(check("{\"applicants\":[{\"mobileNumber\":\"123\"},{\"mobileNumber\":\"9812345678\"}]}"))
                .extracting(FieldError::field).containsExactly("applicants[0].mobileNumber");
        assertThat(check("{\"a\":{\"b\":{\"email\":\"x\"}}}")).extracting(FieldError::field).containsExactly("a.b.email");
    }

    // ---- behaviour of the rules themselves ----

    @Test
    void validRequestHasNoErrors() throws Exception {
        assertThat(check("{\"customerNumber\":\"9812345678\",\"email\":\"ram@example.com\",\"accountNumber\":\"22334455436\","
                + "\"firstName\":\"Ram\",\"branchCode\":\"001\",\"channel\":\"MOBILE_BANKING\"}")).isEmpty();
    }

    @Test
    void fieldNamesAreMatchedCaseInsensitively() throws Exception {
        assertThat(check("{\"CUSTOMERNUMBER\":\"1\"}")).extracting(FieldError::field).containsExactly("CUSTOMERNUMBER");
    }

    @Test
    void nonPiFieldsAreNeverJudged() throws Exception {
        assertThat(check("{\"branchCode\":\"x\",\"remarks\":\"anything at all\",\"channel\":\"\"}")).isEmpty();
    }

    @Test
    void perBankMobileRuleComesFromHeaderOrFromBodyBankCode() throws Exception {
        String body = "{\"customerNumber\":\"9612345678\"}";                   // fine by default, not for STRICTBANK
        assertThat(check(body)).isEmpty();
        assertThat(check(body, "STRICTBANK")).hasSize(1);
        assertThat(check("{\"bankCode\":\"STRICTBANK\",\"customerNumber\":\"9612345678\"}")).hasSize(1);
        assertThat(check("{\"bankCode\":\"OTHER\",\"customerNumber\":\"9612345678\"}")).isEmpty();
        assertThat(check("{\"bankCode\":\"STRICTBANK\",\"customerNumber\":\"9612345678\"}", "STRICTBANK")).hasSize(1);
    }

    // ---- behaviour you may NOT expect: pinned here so a change is deliberate ----

    @Test
    void formatVariantsOfAMobileAreAcceptedBecauseTheValueIsNormalizedFirst() throws Exception {
        for (String ok : new String[]{"981 111 1111", "+977 9811111111", "977-9811111111", " 9811111111 "}) {
            assertThat(check("{\"customerNumber\":\"" + ok + "\"}")).as(ok).isEmpty();
        }
    }

    @Test
    void blankPiValuesAreSkipped_requiredIsCentralsJob() throws Exception {
        assertThat(check("{\"customerNumber\":\"\",\"email\":\"   \"}")).isEmpty();
    }

    @Test
    void piSentAsAJsonNumberIsValidatedLikeText() throws Exception {
        assertThat(check("{\"customerNumber\":123}")).hasSize(1);
        assertThat(check("{\"customerNumber\":9545567548}")).hasSize(1);
        assertThat(check("{\"customerNumber\":9845567548}")).isEmpty();
    }

    @Test
    void mobileWithLettersOrSymbolsIsRejected_notStripped() throws Exception {
        for (String bad : new String[]{"98abc45567548", "9845567548;x", "98.4556.7548", "(98)45567548x"}) {
            assertThat(check("{\"customerNumber\":\"" + bad + "\"}")).as(bad).hasSize(1);
        }
    }

    @Test
    void piInsideAnArrayIsJudgedWithTheFieldsRule() throws Exception {
        assertThat(check("{\"email\":[\"ok@example.com\",\"bad\"]}")).extracting(FieldError::field).containsExactly("email[1]");
        assertThat(check("{\"customerNumber\":true}")).extracting(FieldError::message).containsExactly("Invalid value");
        assertThat(check("{\"customerNumber\":null}")).isEmpty();
    }

    @Test
    void piObjectIsWalkedByItsOwnFieldNames() throws Exception {
        // e.g. a structured address: its sub-fields are judged by their own names.
        assertThat(check("{\"address\":{\"line1\":\"Kathmandu\",\"email\":\"x\"}}")).extracting(FieldError::field)
                .containsExactly("address.email");
    }

    @Test
    void headerAndBodyBankCodeMustAgree() throws Exception {
        assertThat(check("{\"bankCode\":\"STRICTBANK\",\"customerNumber\":\"9812345678\"}", "OTHER"))
                .extracting(FieldError::field).containsExactly("bankCode");
        assertThat(check("{\"bankCode\":\"strictbank\",\"customerNumber\":\"9812345678\"}", "STRICTBANK")).isEmpty();
    }

    @Test
    void queryParametersAreValidated() {
        assertThat(validator.validateQuery(Map.of("customerNumber", List.of("9812345678", "123"), "page", List.of("2")), null))
                .extracting(FieldError::field).containsExactly("customerNumber");
    }

    @Test
    void nameLengthIsJudgedOnWhatCentralReceives() throws Exception {
        // 200 letters + 100 spaces is 300 characters on the wire, even though it would collapse to 201.
        assertThat(check("{\"firstName\":\"" + "A".repeat(100) + " ".repeat(100) + "A".repeat(100) + "\"}")).hasSize(1);
    }

    @Test
    void brokenConfigStopsStartup() {
        assertThatThrownBy(() -> new PiValidator(new ValidationProperties(
                Map.of("email", PiType.EMAIL), "^9[", null, "x", "y", false, null, false, null)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("default-mobile-regex");
        assertThatThrownBy(() -> new PayloadValidator(new ValidationProperties(
                Map.of(), "x", null, "x", "y", false, null, false, null), new PiValidator(RULES)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("pi-fields");
    }

    @Test
    void validatorDoesNotChangeTheBody() throws Exception {
        var node = JSON.readTree("{\"customerNumber\":\"981 111 1111\",\"email\":\"A@B.com\"}");
        String before = node.toString();
        validator.validate(node, null);
        assertThat(node.toString()).isEqualTo(before);
    }
}
