package com.tokenization.vault;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Runs the real migrations against PostgreSQL 16. Skipped automatically when Docker is not available.
 * Run on a machine with Docker:  ./mvnw test -Dtest=PostgresIT
 */
@Testcontainers(disabledWithoutDocker = true)
@SpringBootTest(properties = {"vault.keys.local-file=target/pg-test-keys.properties"})
class PostgresIT {

    @Container
    static final PostgreSQLContainer<?> PG = new PostgreSQLContainer<>("postgres:16");

    @DynamicPropertySource
    static void db(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", PG::getJdbcUrl);
        r.add("spring.datasource.username", PG::getUsername);
        r.add("spring.datasource.password", PG::getPassword);
    }

    @Autowired JdbcTemplate jdbc;

    @Test
    void migrationsApplyAndTablesExist() {
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM pi_vault", Integer.class)).isZero();
        assertThat(jdbc.queryForObject("SELECT last_seq FROM audit_head WHERE id = 1", Long.class)).isZero();
    }
}
