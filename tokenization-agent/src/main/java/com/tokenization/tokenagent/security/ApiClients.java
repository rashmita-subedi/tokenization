package com.tokenization.tokenagent.security;

import com.tokenization.tokenagent.config.AgentProperties;
import com.tokenization.tokenagent.config.AgentProperties.Client;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/** The services allowed to call /agent/**. A key is accepted if its SHA-256 matches a configured client. */
@Component
public class ApiClients {

    private record Entry(Client client, byte[] keyHash) { }

    private final List<Entry> entries;

    public ApiClients(AgentProperties props) {
        Set<String> ids = new HashSet<>();
        for (Client c : props.clients()) {
            if (c.id() == null || c.id().isBlank() || c.keySha256() == null || !c.keySha256().matches("(?i)[0-9a-f]{64}")) {
                throw new IllegalStateException("Each agent.clients entry needs an id and a 64-hex key-sha256");
            }
            if (c.roles() == null || c.roles().isEmpty()) throw new IllegalStateException("agent.clients '" + c.id() + "' has no roles");
            if (!ids.add(c.id())) throw new IllegalStateException("Duplicate agent.clients id: " + c.id());
        }
        this.entries = props.clients().stream()
                .map(c -> new Entry(c, HexFormat.of().parseHex(c.keySha256().toLowerCase(Locale.ROOT))))
                .toList();
    }

    /** Checks every client with a constant-time comparison, so timing does not reveal which client matched. */
    public Optional<Client> authenticate(String presentedKey) {
        byte[] hash = sha256(presentedKey);
        Client found = null;
        for (Entry e : entries) {
            if (MessageDigest.isEqual(e.keyHash(), hash)) found = e.client();
        }
        return Optional.ofNullable(found);
    }

    public static byte[] sha256(String s) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
