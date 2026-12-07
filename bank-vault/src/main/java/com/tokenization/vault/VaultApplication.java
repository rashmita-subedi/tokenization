package com.tokenization.vault;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class VaultApplication {
    public static void main(String[] args) {
        if (args.length > 0 && args[0].equals("init-keys")) System.exit(com.tokenization.vault.ops.InitKeysCommand.run(System.getenv()));
        SpringApplication.run(VaultApplication.class, args);
    }
}
