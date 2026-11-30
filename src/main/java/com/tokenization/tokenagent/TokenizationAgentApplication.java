package com.tokenization.tokenagent;

import com.tokenization.tokenagent.config.AgentProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties(AgentProperties.class)
public class TokenizationAgentApplication {
    public static void main(String[] args) {
        SpringApplication.run(TokenizationAgentApplication.class, args);
    }
}
