package com.tokenization.tokenbroker.keys;

/**
 * Where the broker's secret OPRF key comes from. The broker depends only on {@link #privateKey()}, so the binding can
 * change (file for dev, OpenBao now, an HSM later) without touching broker logic. The key is never stored next to the registry.
 *
 * <p>A standard cloud KMS cannot evaluate the OPRF: it needs the full point k*P, while KMS ECDH APIs return only the
 * x-coordinate. So the realistic options are an HSM whose module returns the full point, or unwrapping the key from
 * OpenBao at start-up (the key then lives in broker memory only).
 */
public interface KeyProvider {

    /** The 32-byte P-256 scalar. Must fail (never invent a key) when the key is missing or invalid. */
    byte[] privateKey();
}
