package com.photoApp.auth_service.controller;

import com.nimbusds.jwt.SignedJWT;
import com.photoApp.auth_service.AbstractIntegrationTest;
import com.photoApp.auth_service.service.RefreshTokenService;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Map;

import org.checkerframework.checker.units.qual.radians;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jwt.SignedJWT;



class LoginIntegrationTest extends AbstractIntegrationTest {

    private static final String EMAIL = "jabir@example.com";
    private static final String PASSWORD = "motdepasse123";
    private static final String PHONE = "+212612345678";

    @Autowired MockMvc mockMvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired RefreshTokenService refreshTokenService;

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

    private ResultActions login(String email, String password) throws Exception {
        return mockMvc.perform(post("/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"email":"%s","password":"%s"}
                    """.formatted(email, password)));
    }

    private String corpsDe(ResultActions result) throws Exception {
        return result.andReturn().getResponse().getContentAsString();
    }

        @Test
    void bons_identifiants_renvoient_200_avec_un_access_token() throws Exception {
        login(EMAIL, PASSWORD)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andExpect(content().string(not(containsString(PASSWORD))))
                .andExpect(content().string(not(containsString("$2"))))
                .andExpect(jsonPath("$.refreshToken").isNotEmpty());
    }

    @Test
    void le_token_emis_appartient_bien_a_l_utilisateur_connecte() throws Exception {
        String token = JsonPath.read(corpsDe(login(EMAIL, PASSWORD)), "$.accessToken");
        String subject = SignedJWT.parse(token).getJWTClaimsSet().getSubject();
        String idEnBase = jdbc.queryForObject("SELECT id::text FROM users WHERE email = ?", String.class, EMAIL);

        assertThat(subject).isEqualTo(idEnBase);
    }

    @Test
    void l_email_est_normalise_a_la_connexion() throws Exception {
        login("  JABIR@Example.COM ", PASSWORD).andExpect(status().isOk());
    }

    @Test
    void mauvais_mot_de_passe_renvoie_401() throws Exception {
        login(EMAIL, "pas-le-bon-mdp")
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid credentials"));
    }

    @Test
    void email_inconnu_et_mauvais_mot_de_passe_sont_indiscernables() throws Exception {
        String mauvaisMdp = corpsDe(login(EMAIL, "pas-le-bon-mdp"));
        String emailInconnu = corpsDe(login("inconnu@example.com", PASSWORD));

        assertThat(emailInconnu).isEqualTo(mauvaisMdp);
    }

    @Test
    void compte_desactive_est_indiscernable_meme_avec_un_mauvais_mot_de_passe() throws Exception {
        String reference = corpsDe(login(EMAIL, "pas-le-bon-mdp"));
        jdbc.update("UPDATE users SET enabled = false WHERE email = ?", EMAIL);

        ResultActions bonMdp = login(EMAIL, PASSWORD);
        bonMdp.andExpect(status().isUnauthorized());
        assertThat(corpsDe(bonMdp)).isEqualTo(reference);

        assertThat(corpsDe(login(EMAIL, "pas-le-bon-mdp"))).isEqualTo(reference);
    }

    @Test
    void champs_vides_renvoient_400() throws Exception {
        login(EMAIL, "").andExpect(status().isBadRequest());
        login("", PASSWORD).andExpect(status().isBadRequest());
    }

        @Test
    void le_refresh_token_est_stocke_sous_forme_de_hash_uniquement() throws Exception {
        String refresh = JsonPath.read(corpsDe(login(EMAIL, PASSWORD)), "$.refreshToken");

        assertThat(refresh).hasSize(43).matches("[A-Za-z0-9_-]+");

        Map<String, Object> row = jdbc.queryForMap(
                "SELECT token_hash, used, revoked, expires_at > now() + interval '6 days' AS long_lived "
                        + "FROM refresh_tokens");
        assertThat(row.get("token_hash")).isEqualTo(refreshTokenService.hash(refresh)).isNotEqualTo(refresh);
        assertThat(row.get("used")).isEqualTo(false);
        assertThat(row.get("revoked")).isEqualTo(false);
        assertThat(row.get("long_lived")).isEqualTo(true);

        assertThat(jdbc.queryForObject(
                "SELECT count(*) FROM refresh_tokens WHERE token_hash = ?", Long.class, refresh)).isZero();
    }

    @Test
    void chaque_connexion_ouvre_sa_propre_famille() throws Exception {
        String r1 = JsonPath.read(corpsDe(login(EMAIL, PASSWORD)), "$.refreshToken");
        String r2 = JsonPath.read(corpsDe(login(EMAIL, PASSWORD)), "$.refreshToken");

        assertThat(r1).isNotEqualTo(r2);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM refresh_tokens", Long.class)).isEqualTo(2L);
        assertThat(jdbc.queryForObject(
                "SELECT count(DISTINCT family_id) FROM refresh_tokens", Long.class)).isEqualTo(2L);
    }

    @Test
    void un_echec_de_connexion_ne_cree_aucun_refresh_token() throws Exception {
        login(EMAIL, "pas-le-bon-mdp").andExpect(status().isUnauthorized());
        login("inconnu@example.com", PASSWORD).andExpect(status().isUnauthorized());

        assertThat(jdbc.queryForObject("SELECT count(*) FROM refresh_tokens", Long.class)).isZero();
    }
}