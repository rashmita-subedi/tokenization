package com.tokenization.tokenbroker;

import com.tokenization.tokenbroker.tools.AddBankCommand;
import com.tokenization.tokenbroker.tools.InitKeyCommand;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;

import java.util.Arrays;

/**
 * One jar, three commands:
 * <pre>
 *   java -jar token-broker.jar [broker]                         the neutral broker (default)
 *   java -jar token-broker.jar init-key [--print-openbao]       create the OPRF key
 *   java -jar token-broker.jar add-bank CODE [rate] [cap]       register a bank, print its API key once
 * </pre>
 */
@SpringBootApplication(exclude = DataSourceAutoConfiguration.class)   // the broker builds its own registry DataSource
public class TokenBrokerApplication {

    public static void main(String[] args) throws Exception {
        String cmd = args.length > 0 && !args[0].startsWith("-") ? args[0] : "broker";
        String[] rest = args.length > 0 && !args[0].startsWith("-") ? Arrays.copyOfRange(args, 1, args.length) : args;
        switch (cmd) {
            case "broker" -> SpringApplication.run(TokenBrokerApplication.class, rest);
            case "init-key" -> System.exit(InitKeyCommand.run(rest, System.getenv()));
            case "add-bank" -> System.exit(AddBankCommand.run(rest, System.getenv()));
            default -> {
                System.err.println("Unknown command \"" + cmd + "\". Use broker, init-key or add-bank.");
                System.exit(1);
            }
        }
    }
}
