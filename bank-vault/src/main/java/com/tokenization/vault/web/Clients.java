package com.tokenization.vault.web;

import com.tokenization.vault.config.VaultProperties;
import com.tokenization.vault.config.VaultProperties.Client;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

/** The services allowed to call the vault. A key is accepted if its SHA-256 matches a configured client. */
@Component
public class Clients {

    private record Entry(Client client, byte[] keyHash) {}

    private final List<Entry> entries;

    public Clients(VaultProperties props) {
        this.entries = props.clients().stream()
                .map(c -> new Entry(c, HexFormat.of().parseHex(c.keySha256().toLowerCase())))
                .toList();
    }

    /** Compares against every client in constant time per comparison, so response time does not reveal which client matched. */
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
