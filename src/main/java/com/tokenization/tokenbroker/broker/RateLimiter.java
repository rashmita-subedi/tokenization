package com.tokenization.tokenbroker.broker;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/** Sliding-window limiter per key (bank + action). In memory: one broker node. */
public final class RateLimiter {

    private final long windowMs;
    private final LongSupplier clock;
    private final Map<String, Deque<Long>> hits = new ConcurrentHashMap<>();

    public RateLimiter() {
        this(60_000, System::currentTimeMillis);
    }

    RateLimiter(long windowMs, LongSupplier clock) {
        this.windowMs = windowMs;
        this.clock = clock;
    }

    /** Returns the seconds to wait when over the limit, else 0 and records the call. */
    public long take(String key, int max) {
        Deque<Long> q = hits.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (q) {
            long now = clock.getAsLong();
            while (!q.isEmpty() && now - q.peekFirst() >= windowMs) q.pollFirst();
            if (q.size() >= max) return Math.max(1, (q.peekFirst() + windowMs - now + 999) / 1000);
            q.addLast(now);
            return 0;
        }
    }
}
