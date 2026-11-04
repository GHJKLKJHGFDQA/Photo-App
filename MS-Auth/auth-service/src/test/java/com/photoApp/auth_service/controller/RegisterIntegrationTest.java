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

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
@TestPropertySource(properties = "DB_PASSWORD=unused-in-tests")
class RegisterIntegrationTest {

    private static final String PHONE = "+212612345678";

    @Autowired MockMvc mockMvc;
    @Autowired JdbcTemplate jdbc;

    @BeforeEach
    void viderLaBase() {
        // ON DELETE CASCADE nettoie aussi user_roles et refresh_tokens
        jdbc.update("DELETE FROM users");
    }

    private static String json(String email, String password, String phone) {
        return """
            {"email":"%s","password":"%s","phone":"%s"}
            """.formatted(email, password, phone);
    }

    private ResultActions register(String body) throws Exception {
        return mockMvc.perform(post("/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(body));
    }

    private long countUsers() {
        return jdbc.queryForObject("SELECT count(*) FROM users", Long.class);
    }

    @Test
    void inscription_valide_cree_un_compte_actif_avec_hash_bcrypt_et_role_user() throws Exception {
        register(json("  Jabir@Example.COM ", "motdepasse123", PHONE))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").exists())
                .andExpect(jsonPath("$.email").value("jabir@example.com"))
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.passwordHash").doesNotExist());

        Map<String, Object> row = jdbc.queryForMap(
                "SELECT password_hash, enabled, phone FROM users WHERE email = ?", "jabir@example.com");
        assertThat((String) row.get("password_hash")).startsWith("$2").hasSize(60);
        assertThat(row.get("enabled")).isEqualTo(true);
        assertThat(row.get("phone")).isEqualTo(PHONE);

        List<String> roles = jdbc.queryForList(
                "SELECT r.name FROM user_roles ur "
                        + "JOIN users u ON u.id = ur.user_id "
                        + "JOIN roles r ON r.id = ur.role_id WHERE u.email = ?",
                String.class, "jabir@example.com");
        assertThat(roles).containsExactly("USER");
    }

    @Test
    void un_doublon_renvoie_409_et_ne_cree_qu_un_compte() throws Exception {
        register(json("jabir@example.com", "motdepasse123", PHONE)).andExpect(status().isCreated());

        register(json("  JABIR@example.COM ", "motdepasse123", PHONE))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.status").value(409));

        assertThat(countUsers()).isEqualTo(1);
    }

    @Test
    void l_index_unique_de_la_base_est_le_dernier_rempart() throws Exception {
        // Ligne insérée "à la main" avec une casse différente : existsByEmail (égalité exacte)
        // ne la voit pas, seul l'index unique sur lower(email) peut refuser l'insertion.
        jdbc.update("INSERT INTO users (email, password_hash, phone) VALUES (?, ?, ?)",
                "Jabir@Example.com", "x", PHONE);

        register(json("jabir@example.com", "motdepasse123", PHONE))
                .andExpect(status().isConflict());

        assertThat(countUsers()).isEqualTo(1);
    }

    @Test
    void mot_de_passe_trop_court_renvoie_400_sans_reveler_la_valeur() throws Exception {
        register(json("a@b.com", "Qz7xK", PHONE))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fields[*].field").value(hasItem("password")))
                .andExpect(content().string(not(containsString("Qz7xK"))));

        assertThat(countUsers()).isZero();
    }

    @Test
    void telephone_absent_renvoie_400() throws Exception {
        register("{\"email\":\"a@b.com\",\"password\":\"motdepasse123\"}")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fields[*].field").value(hasItem("phone")));
    }

    @Test
    void json_mal_forme_renvoie_400() throws Exception {
        register("{\"email\":").andExpect(status().isBadRequest());
    }

    @Test
    void les_routes_publiques_et_verrouillees_se_comportent_comme_prevu() throws Exception {
        mockMvc.perform(get("/actuator/health")).andExpect(status().isOk());
        mockMvc.perform(get("/anything")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/auth/register")).andExpect(status().isUnauthorized());
    }
}