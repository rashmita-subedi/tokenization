package com.tokenization.validation;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * The tokenization agent's request validation and proxy to central, without tokenizing: no vault, no key store.
 * Invalid requests on the /v4 (any /vN) paths get the v4 400; valid ones are forwarded to central unchanged.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class PiValidationApplication {

    public static void main(String[] args) {
        SpringApplication.run(PiValidationApplication.class, args);
    }
}
