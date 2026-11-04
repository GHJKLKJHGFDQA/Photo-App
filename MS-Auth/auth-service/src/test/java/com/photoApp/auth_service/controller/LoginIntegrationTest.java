package com.photoApp.auth_service.controller;

import com.photoApp.auth_service.TestcontainersConfiguration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
@TestPropertySource(properties = "DB_PASSWORD=unused-in-tests")
class LoginIntegrationTest {

    private static final String EMAIL = "jabir@example.com";
    private static final String PASSWORD = "motdepasse123";
    private static final String PHONE = "+212612345678";

    @Autowired MockMvc mockMvc;
    @Autowired JdbcTemplate jdbc;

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
    void bons_identifiants_renvoient_200_avec_l_identite() throws Exception {
        login(EMAIL, PASSWORD)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").exists())
                .andExpect(jsonPath("$.email").value(EMAIL))
                .andExpect(jsonPath("$.roles[0]").value("USER"))
                .andExpect(content().string(not(containsString(PASSWORD))))
                .andExpect(content().string(not(containsString("$2"))));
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
}