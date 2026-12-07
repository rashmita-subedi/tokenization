package com.tokenization.tokenagent;

import com.tokenization.tokenagent.config.AgentProperties;
import com.tokenization.tokenagent.ops.BackfillCommand;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

import java.util.Arrays;

@SpringBootApplication
@EnableConfigurationProperties(AgentProperties.class)
public class TokenizationAgentApplication {
    public static void main(String[] args) {
        if (args.length > 0 && args[0].equals("backfill")) {
            System.exit(BackfillCommand.run(Arrays.copyOfRange(args, 1, args.length)));
        }
        SpringApplication.run(TokenizationAgentApplication.class, args);
    }
}
