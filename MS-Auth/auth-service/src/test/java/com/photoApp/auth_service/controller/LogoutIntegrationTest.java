package com.photoApp.auth_service.controller;

import com.jayway.jsonpath.JsonPath;
import com.photoApp.auth_service.AbstractIntegrationTest;
import com.photoApp.auth_service.exception.InvalidRefreshTokenException;
import com.photoApp.auth_service.service.AuthService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class LogoutIntegrationTest extends AbstractIntegrationTest {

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

    private String nouvelleSession() {
        return authService.login(EMAIL, PASSWORD).refreshToken();
    }

    private ResultActions appeler(String chemin, String refreshToken) throws Exception {
        return mockMvc.perform(post(chemin)
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"refreshToken":"%s"}
                    """.formatted(refreshToken)));
    }

    private ResultActions logout(String token) throws Exception {
        return appeler("/auth/logout", token);
    }

    private ResultActions refresh(String token) throws Exception {
        return appeler("/auth/refresh", token);
    }

    private String corps(ResultActions result) throws Exception {
        return result.andReturn().getResponse().getContentAsString();
    }

    private long vivants() {
        return jdbc.queryForObject("SELECT count(*) FROM refresh_tokens WHERE NOT revoked", Long.class);
    }

    @Test
    void la_deconnexion_revoque_la_session_et_le_token_ne_sert_plus() throws Exception {
        String token = nouvelleSession();

        logout(token).andExpect(status().isNoContent()).andExpect(content().string(""));

        assertThat(vivants()).isZero();
        refresh(token).andExpect(status().isUnauthorized());
    }

    @Test
    void un_ancien_token_de_la_session_deconnecte_aussi_la_session() throws Exception {
        String r1 = nouvelleSession();
        String r2 = JsonPath.read(corps(refresh(r1).andExpect(status().isOk())), "$.refreshToken");

        logout(r1).andExpect(status().isNoContent());

        assertThat(vivants()).isZero();
        refresh(r2).andExpect(status().isUnauthorized());
    }

    @Test
    void la_deconnexion_est_idempotente_et_ne_revele_rien() throws Exception {
        String token = nouvelleSession();

        String premier = corps(logout(token).andExpect(status().isNoContent()));
        String second = corps(logout(token).andExpect(status().isNoContent()));
        String inconnu = corps(logout("A".repeat(43)).andExpect(status().isNoContent()));

        assertThat(premier).isEmpty();
        assertThat(second).isEqualTo(premier);
        assertThat(inconnu).isEqualTo(premier);
    }

    @Test
    void les_autres_sessions_restent_actives() throws Exception {
        String sessionA = nouvelleSession();
        String sessionB = nouvelleSession();

        logout(sessionA).andExpect(status().isNoContent());

        assertThat(vivants()).isEqualTo(1L);
        refresh(sessionB).andExpect(status().isOk());
    }

    @Test
    void un_access_token_perime_dans_l_en_tete_n_empeche_pas_la_deconnexion() throws Exception {
        String token = nouvelleSession();

        mockMvc.perform(post("/auth/logout")
                        .header("Authorization", "Bearer un-access-token-expire")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {"refreshToken":"%s"}
                            """.formatted(token)))
                .andExpect(status().isNoContent());

        assertThat(vivants()).isZero();
    }

    @Test
    void un_corps_invalide_renvoie_400() throws Exception {
        mockMvc.perform(post("/auth/logout").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());
        logout("").andExpect(status().isBadRequest());
    }

    @Test
    void deconnexion_et_renouvellement_simultanes_ne_laissent_aucun_token_vivant() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            for (int i = 0; i < 30; i++) {
                jdbc.update("DELETE FROM refresh_tokens");
                String token = nouvelleSession();

                CountDownLatch depart = new CountDownLatch(1);
                Future<Object> renouvellement = pool.submit(() -> {
                    depart.await();
                    try {
                        authService.refresh(token);
                    } catch (InvalidRefreshTokenException ignore) {
                        // refusé parce que la déconnexion a gagné : c'est un résultat valide
                    }
                    return null;
                });
                Future<Object> deconnexion = pool.submit(() -> {
                    depart.await();
                    authService.logout(token);
                    return null;
                });

                depart.countDown();
                renouvellement.get();
                deconnexion.get();

                assertThat(vivants()).as("itération %d", i).isZero();
            }
        } finally {
            pool.shutdown();
        }
    }
}