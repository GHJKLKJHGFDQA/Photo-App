package com.photoApp.auth_service.service;

import com.photoApp.auth_service.AbstractIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class RefreshTokenServiceTest extends AbstractIntegrationTest {

    @Autowired RefreshTokenService service;
    @Autowired JdbcTemplate jdbc;

    private UUID creerUtilisateur() {
        jdbc.update("DELETE FROM users");
        return jdbc.queryForObject(
                "INSERT INTO users (email, password_hash, phone) "
                        + "VALUES ('t@example.com', 'x', '+212600000000') RETURNING id",
                UUID.class);
    }

    private long compter(String valeur) {
        return jdbc.queryForObject(
                "SELECT count(*) FROM refresh_tokens WHERE token_hash = ?", Long.class, valeur);
    }

    @Test
    void le_hash_correspond_au_vecteur_de_reference_sha256() {
        assertThat(service.hash("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void les_tokens_sont_longs_aleatoires_et_en_base64url() {
        UUID userId = creerUtilisateur();

        var t1 = service.issueForNewSession(userId);
        var t2 = service.issueForNewSession(userId);

        assertThat(t1.value()).hasSize(43).matches("[A-Za-z0-9_-]+");
        assertThat(t1.value()).isNotEqualTo(t2.value());
    }

    @Test
    void seul_le_hash_est_persiste_et_la_duree_est_celle_configuree() {
        UUID userId = creerUtilisateur();

        var token = service.issueForNewSession(userId);

        assertThat(token.expiresInSeconds()).isEqualTo(7 * 24 * 3600L);
        assertThat(compter(service.hash(token.value()))).isEqualTo(1L);
        assertThat(compter(token.value())).isZero();
    }
}