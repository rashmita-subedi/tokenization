package com.tokenization.tokenbroker.broker;

import com.tokenization.tokenbroker.oprf.P256Oprf;

import java.util.Locale;

/**
 * What this broker process does (BROKER_MODE).
 *
 * @param server      the OPRF key (whole key in SINGLE, one share in SHARE); null in REGISTRY, which holds no key
 * @param shareIndex  this share's index (SHARE only, else 0)
 * @param fingerprint the key fingerprint the local database is bound to: the whole key's (SINGLE), the share's
 *                    (SHARE) or the group public key's from the share directory (REGISTRY, equal to the SINGLE one)
 */
public record OprfRole(Mode mode, P256Oprf.Server server, int shareIndex, String fingerprint) {

    public enum Mode {
        SINGLE, SHARE, REGISTRY;

        public static Mode parse(String value) {
            String v = value == null || value.isBlank() ? "single" : value.trim();
            try {
                return Mode.valueOf(v.toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Unknown BROKER_MODE \"" + v + "\" (use single, share or registry).");
            }
        }
    }

    /** Answers POST /oprf/evaluate. */
    public boolean evaluates() {
        return mode != Mode.REGISTRY;
    }

    /** Answers POST /token/issue. */
    public boolean issues() {
        return mode != Mode.SHARE;
    }
}
