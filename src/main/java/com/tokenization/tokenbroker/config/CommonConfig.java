package com.tokenization.tokenbroker.config;

import com.tokenization.tokenbroker.types.IdentifierTypes;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class CommonConfig {

    /** types.file (env TYPES_FILE); blank means the bundled config/types.json. */
    @Bean
    public IdentifierTypes identifierTypes(@Value("${types.file:}") String file) {
        return IdentifierTypes.load(file);
    }
}
