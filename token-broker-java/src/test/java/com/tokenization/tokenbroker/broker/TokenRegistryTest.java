package com.tokenization.tokenbroker.broker;

import com.tokenization.tokenbroker.TestBroker;
import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.types.IdentifierType;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.sqlite.SQLiteDataSource;

import java.util.Iterator;
import java.util.List;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TokenRegistryTest {

    private static TokenRegistry newRegistry() {
        SQLiteDataSource ds = new SQLiteDataSource();
        ds.setUrl("jdbc:sqlite:" + TestBroker.newDir().resolve("r.db"));
        return new TokenRegistry(new JdbcTemplate(ds));
    }

    private static IdentifierType typeDrawing(String name, String... tokens) {
        Iterator<String> it = List.of(tokens).iterator();
        return new IdentifierType(name, Pattern.compile(".*"), "bad", it::next);
    }

    @Test
    void aTokenCollisionDrawsAgain() {
        TokenRegistry r = newRegistry();
        assertThat(r.issue(typeDrawing("MOBILE", "9800000000"), "mt_" + "1".repeat(32), "SCB", 100).token()).isEqualTo("9800000000");
        TokenRegistry.Issued second = r.issue(typeDrawing("MOBILE", "9800000000", "9800000000", "9711111111"), "mt_" + "2".repeat(32), "SCB", 100);
        assertThat(second).isEqualTo(new TokenRegistry.Issued("9711111111", true));
        assertThat(r.size()).isEqualTo(2);
    }

    @Test
    void aMatchTokenOfAnotherTypeIsAConflict() {
        TokenRegistry r = newRegistry();
        r.issue(typeDrawing("MOBILE", "9800000000"), "mt_" + "1".repeat(32), "SCB", 100);
        assertThatThrownBy(() -> r.issue(typeDrawing("NATIONAL_ID", "TKAAAA"), "mt_" + "1".repeat(32), "SCB", 100))
                .isInstanceOfSatisfying(ApiException.class, e -> assertThat(e.status()).isEqualTo(409));
    }

    @Test
    void rateLimiterSlidesItsWindow() {
        long[] now = {0};
        RateLimiter l = new RateLimiter(60_000, () -> now[0]);
        assertThat(l.take("k", 2)).isZero();
        now[0] = 30_000;
        assertThat(l.take("k", 2)).isZero();
        assertThat(l.take("k", 2)).isEqualTo(30);
        now[0] = 60_000;
        assertThat(l.take("k", 2)).as("the first call has left the window").isZero();
    }
}
