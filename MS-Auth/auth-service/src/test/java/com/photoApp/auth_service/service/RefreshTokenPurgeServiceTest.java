package com.photoApp.auth_service.service;

import com.photoApp.auth_service.AbstractIntegrationTest;
import com.photoApp.auth_service.config.PurgeProperties;
import com.photoApp.auth_service.repository.RefreshTokenRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class RefreshTokenPurgeServiceTest extends AbstractIntegrationTest {

    @Autowired RefreshTokenRepository repository;
    @Autowired RefreshTokenPurgeJob job;
    @Autowired JdbcTemplate jdbc;

    private UUID userId;

    @BeforeEach
    void preparer() {
        jdbc.update("DELETE FROM users");
        userId = jdbc.queryForObject(
                "INSERT INTO users (email, password_hash, phone) "
                        + "VALUES ('p@example.com', 'x', '+212600000000') RETURNING id",
                UUID.class);
    }

    private void insererToken(String decalage) {
        jdbc.update("""
                INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at)
                VALUES (?, gen_random_uuid(), encode(sha256(gen_random_uuid()::text::bytea), 'hex'),
                        now() + ?::interval)
                """, userId, decalage);
    }

    private long restants() {
        return jdbc.queryForObject("SELECT count(*) FROM refresh_tokens", Long.class);
    }

    private RefreshTokenPurgeService service(Clock clock, int tailleDeLot) {
        return new RefreshTokenPurgeService(repository, new PurgeProperties(Duration.ofDays(1), tailleDeLot), clock);
    }

    @Test
    void ne_supprime_que_les_tokens_expires_depuis_plus_longtemps_que_la_retention() {
        insererToken("-10 days");
        insererToken("-2 days");
        insererToken("-1 hour");
        insererToken("1 day");

        int supprimes = service(Clock.systemUTC(), 1000).purgeExpired();

        assertThat(supprimes).isEqualTo(2);
        assertThat(restants()).isEqualTo(2L);
    }

    @Test
    void les_tokens_utilises_ou_revoques_mais_non_expires_sont_conserves() {
        insererToken("3 days");
        insererToken("5 days");
        jdbc.update("UPDATE refresh_tokens SET used = true, revoked = true");

        int supprimes = service(Clock.systemUTC(), 1000).purgeExpired();

        assertThat(supprimes).isZero();
        assertThat(restants()).isEqualTo(2L);
    }

    @Test
    void la_suppression_se_fait_par_lots() {
        for (int i = 0; i < 25; i++) {
            insererToken("-3 days");
        }

        int supprimes = service(Clock.systemUTC(), 10).purgeExpired();

        assertThat(supprimes).isEqualTo(25);
        assertThat(restants()).isZero();
    }

    @Test
    void une_horloge_fixe_permet_de_voyager_dans_le_temps() {
        insererToken("5 days");
        Clock dansUnMois = Clock.fixed(Instant.now().plus(Duration.ofDays(30)), ZoneOffset.UTC);

        assertThat(service(Clock.systemUTC(), 1000).purgeExpired()).isZero();
        assertThat(service(dansUnMois, 1000).purgeExpired()).isEqualTo(1);
        assertThat(restants()).isZero();
    }

    @Test
    void une_table_vide_ne_pose_pas_de_probleme() {
        assertThat(service(Clock.systemUTC(), 1000).purgeExpired()).isZero();
    }

    @Test
    void la_tache_planifiee_purge_bien_les_tokens_expires() {
        insererToken("-3 days");
        insererToken("2 days");

        job.run();

        assertThat(restants()).isEqualTo(1L);
    }
}