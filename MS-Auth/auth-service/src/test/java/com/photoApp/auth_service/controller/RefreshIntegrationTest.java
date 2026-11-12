package com.photoApp.auth_service.controller;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jwt.SignedJWT;
import com.photoApp.auth_service.AbstractIntegrationTest;
import com.photoApp.auth_service.dto.TokenResponse;
import com.photoApp.auth_service.exception.InvalidRefreshTokenException;
import com.photoApp.auth_service.service.AuthService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class RefreshIntegrationTest extends AbstractIntegrationTest {

    private static final String EMAIL = "jabir@example.com";
    private static final String PASSWORD = "motdepasse123";
    private static final String PHONE = "+212612345678";

    @Autowired MockMvc mockMvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired AuthService authService;

    @BeforeEach
    void preparerUnCompte() throws Exception {
        jdbc.update("DELETE FROM users");
        mockMvc.perform(post("/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"email":"%s","password":"%s","phone":"%s"}
                    """.formatted(EMAIL, PASSWORD, PHONE)))
                .andExpect(status().isCreated());
    }

    private TokenResponse connecter() {
        return authService.login(EMAIL, PASSWORD);
    }

    private ResultActions refresh(String refreshToken) throws Exception {
        return mockMvc.perform(post("/auth/refresh")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"refreshToken":"%s"}
                    """.formatted(refreshToken)));
    }

    private String corps(ResultActions result) throws Exception {
        return result.andReturn().getResponse().getContentAsString();
    }

    private long compter(String sql) {
        return jdbc.queryForObject(sql, Long.class);
    }

    @Test
    void un_refresh_valide_renvoie_une_nouvelle_paire_dans_la_meme_famille() throws Exception {
        TokenResponse initial = connecter();

        String body = corps(refresh(initial.refreshToken()).andExpect(status().isOk()));
        String nouvelAccess = JsonPath.read(body, "$.accessToken");
        String nouveauRefresh = JsonPath.read(body, "$.refreshToken");

        assertThat(nouveauRefresh).isNotEqualTo(initial.refreshToken()).hasSize(43);
        assertThat(nouvelAccess).isNotEqualTo(initial.accessToken());
        assertThat(compter("SELECT count(*) FROM refresh_tokens")).isEqualTo(2L);
        assertThat(compter("SELECT count(DISTINCT family_id) FROM refresh_tokens")).isEqualTo(1L);
        assertThat(compter("SELECT count(*) FROM refresh_tokens WHERE used")).isEqualTo(1L);
    }

    @Test
    void un_refresh_token_ne_sert_qu_une_fois() throws Exception {
        String token = connecter().refreshToken();

        refresh(token).andExpect(status().isOk());

        refresh(token).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid refresh token"));
    }

    @Test
    void inconnu_expire_revoque_ou_compte_desactive_renvoient_la_meme_reponse() throws Exception {
        String reference = corps(refresh("A".repeat(43)).andExpect(status().isUnauthorized()));
        assertThat(reference).contains("Invalid refresh token");

        String expire = connecter().refreshToken();
        jdbc.update("UPDATE refresh_tokens SET expires_at = now() - interval '1 minute'");
        assertThat(corps(refresh(expire).andExpect(status().isUnauthorized()))).isEqualTo(reference);

        jdbc.update("DELETE FROM refresh_tokens");
        String revoque = connecter().refreshToken();
        jdbc.update("UPDATE refresh_tokens SET revoked = true");
        assertThat(corps(refresh(revoque).andExpect(status().isUnauthorized()))).isEqualTo(reference);

        jdbc.update("DELETE FROM refresh_tokens");
        String desactive = connecter().refreshToken();
        jdbc.update("UPDATE users SET enabled = false");
        assertThat(corps(refresh(desactive).andExpect(status().isUnauthorized()))).isEqualTo(reference);
    }

    @Test
    void un_compte_desactive_ne_laisse_ni_nouveau_token_ni_token_consomme() throws Exception {
        String token = connecter().refreshToken();
        jdbc.update("UPDATE users SET enabled = false");

        refresh(token).andExpect(status().isUnauthorized());

        assertThat(compter("SELECT count(*) FROM refresh_tokens")).isEqualTo(1L);
        assertThat(compter("SELECT count(*) FROM refresh_tokens WHERE used")).isZero();
    }

    @Test
    void le_nouvel_access_token_reflete_les_roles_actuels() throws Exception {
        TokenResponse initial = connecter();
        jdbc.update("INSERT INTO user_roles (user_id, role_id) SELECT id, 2 FROM users");

        String nouvelAccess = JsonPath.read(
                corps(refresh(initial.refreshToken()).andExpect(status().isOk())), "$.accessToken");

        assertThat(SignedJWT.parse(initial.accessToken()).getJWTClaimsSet().getStringListClaim("roles"))
                .containsExactly("USER");
        assertThat(SignedJWT.parse(nouvelAccess).getJWTClaimsSet().getStringListClaim("roles"))
                .containsExactlyInAnyOrder("ADMIN", "USER");
    }

    @Test
    void un_corps_invalide_renvoie_400() throws Exception {
        mockMvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());
        refresh("").andExpect(status().isBadRequest());
    }

    @Test
    void un_bearer_perime_est_ignore_sur_les_routes_publiques() throws Exception {
        String refresh = connecter().refreshToken();

        mockMvc.perform(post("/auth/login")
                        .header("Authorization", "Bearer un-ancien-token-perime")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {"email":"%s","password":"%s"}
                            """.formatted(EMAIL, PASSWORD)))
                .andExpect(status().isOk());

        mockMvc.perform(post("/auth/refresh")
                        .header("Authorization", "Bearer un-ancien-token-perime")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {"refreshToken":"%s"}
                            """.formatted(refresh)))
                .andExpect(status().isOk());
    }

    @Test
    void huit_requetes_simultanees_avec_le_meme_token_ne_reussissent_qu_une_fois() throws Exception {
        String token = connecter().refreshToken();
        int threads = 8;

        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch prets = new CountDownLatch(threads);
        CountDownLatch depart = new CountDownLatch(1);
        List<Future<Boolean>> resultats = new ArrayList<>();

        for (int i = 0; i < threads; i++) {
            resultats.add(pool.submit(() -> {
                prets.countDown();
                depart.await();
                try {
                    authService.refresh(token);
                    return true;
                } catch (InvalidRefreshTokenException e) {
                    return false;
                }
            }));
        }
        prets.await();
        depart.countDown();

        int succes = 0;
        for (Future<Boolean> resultat : resultats) {
            if (resultat.get()) {
                succes++;
            }
        }
        pool.shutdown();

        assertThat(succes).isEqualTo(1);
                assertThat(compter("SELECT count(*) FROM refresh_tokens WHERE NOT revoked")).isZero();
    }
        @Test
    void le_rejeu_d_un_ancien_token_revoque_toute_la_famille_y_compris_le_token_vole() throws Exception {
        String r1 = connecter().refreshToken();
        String r2 = JsonPath.read(corps(refresh(r1).andExpect(status().isOk())), "$.refreshToken");

        refresh(r1).andExpect(status().isUnauthorized());

        assertThat(compter("SELECT count(*) FROM refresh_tokens WHERE NOT revoked")).isZero();
        refresh(r2).andExpect(status().isUnauthorized());
    }

    @Test
    void la_reponse_a_un_rejeu_est_identique_a_celle_d_un_token_inconnu() throws Exception {
        String r1 = connecter().refreshToken();
        refresh(r1).andExpect(status().isOk());

        String rejeu = corps(refresh(r1).andExpect(status().isUnauthorized()));
        String inconnu = corps(refresh("A".repeat(43)).andExpect(status().isUnauthorized()));

        assertThat(rejeu).contains("Invalid refresh token");
        assertThat(rejeu).isEqualTo(inconnu);
    }

    @Test
    void un_rejeu_ne_touche_pas_aux_autres_sessions_de_l_utilisateur() throws Exception {
        String sessionA = connecter().refreshToken();
        String sessionB = connecter().refreshToken();

        refresh(sessionA).andExpect(status().isOk());
        refresh(sessionA).andExpect(status().isUnauthorized());

        assertThat(compter("SELECT count(*) FROM refresh_tokens WHERE NOT revoked")).isEqualTo(1L);
        refresh(sessionB).andExpect(status().isOk());
    }

    @Test
    void un_token_inconnu_ne_revoque_rien() throws Exception {
        connecter();

        refresh("B".repeat(43)).andExpect(status().isUnauthorized());

        assertThat(compter("SELECT count(*) FROM refresh_tokens WHERE revoked")).isZero();
    }
}