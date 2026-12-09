package com.tokenization.tokenbroker;

import com.tokenization.tokenbroker.tools.AddBankCommand;
import com.tokenization.tokenbroker.tools.BackupCommands;
import com.tokenization.tokenbroker.tools.InitKeyCommand;
import com.tokenization.tokenbroker.tools.DkgCommand;
import com.tokenization.tokenbroker.tools.SplitKeyCommand;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;

import java.util.Arrays;

/**
 * One jar, several commands:
 * <pre>
 *   java -jar token-broker.jar [broker]                                   the neutral broker (default)
 *   java -jar token-broker.jar init-key [--print-openbao]                 create the OPRF key
 *   java -jar token-broker.jar add-bank CODE [rate] [cap] [--cert=FILE]   register a bank, print its API key once
 *   java -jar token-broker.jar backup DIR                                 snapshot the registry and banks.json
 *   java -jar token-broker.jar verify-backup DIR                          check a backup (restore drill)
 *   java -jar token-broker.jar dkg init|keys|round1|round2|round3|finish ...  distributed key generation: bank shares, nobody holds k
 *   java -jar token-broker.jar split-key --threshold=T --member=BANK=URL... --out=DIR [--new]
 *                                                                         split an EXISTING key into bank shares (migration)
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
            case "backup" -> System.exit(BackupCommands.backup(rest, System.getenv()));
            case "verify-backup" -> System.exit(BackupCommands.verify(rest, System.getenv()));
            case "split-key" -> System.exit(SplitKeyCommand.run(rest, System.getenv()));
            case "dkg" -> System.exit(DkgCommand.run(rest, System.getenv()));
            default -> {
                System.err.println("Unknown command \"" + cmd + "\". Use broker, init-key, add-bank, backup, verify-backup, dkg or split-key.");
                System.exit(1);
            }
        }
    }
}
