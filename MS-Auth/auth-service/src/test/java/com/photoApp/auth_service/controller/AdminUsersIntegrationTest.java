package com.photoApp.auth_service.controller;

import com.jayway.jsonpath.JsonPath;
import com.photoApp.auth_service.AbstractIntegrationTest;
import com.photoApp.auth_service.dto.UserListQuery;
import com.photoApp.auth_service.security.AuthUserDetails;
import com.photoApp.auth_service.service.TokenService;
import com.photoApp.auth_service.service.UserService;
import jakarta.persistence.EntityManagerFactory;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AdminUsersIntegrationTest extends AbstractIntegrationTest {

    private static final Instant DEBUT = Instant.parse("2026-01-01T00:00:00Z");

    @Autowired MockMvc mockMvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired TokenService tokenService;
    @Autowired UserService userService;
    @Autowired EntityManagerFactory entityManagerFactory;

    @BeforeEach
    void vider() {
        jdbc.update("DELETE FROM users");
    }

    private String jeton(String... roles) {
        return tokenService.generateAccessToken(
                new AuthUserDetails(UUID.randomUUID(), "caller@example.com", "x", true, Set.of(roles))).value();
    }

    private void utilisateur(String email, Instant creeLe, int... roleIds) {
        jdbc.update("INSERT INTO users (email, password_hash, phone, created_at) "
                        + "VALUES (?, 'x', '+212600000000', ?)", email, Timestamp.from(creeLe));
        for (int roleId : roleIds) {
            jdbc.update("INSERT INTO user_roles (user_id, role_id) SELECT id, ? FROM users WHERE email = ?",
                    roleId, email);
        }
    }

    private void creer(int nombre) {
        for (int i = 0; i < nombre; i++) {
            utilisateur(String.format("user%02d@example.com", i), DEBUT.plusSeconds(i), 1);
        }
    }

    private ResultActions lister(String token, String query) throws Exception {
        return mockMvc.perform(get("/admin/users" + query).header("Authorization", "Bearer " + token));
    }

    @Test
    void sans_jeton_la_reponse_est_401() throws Exception {
        mockMvc.perform(get("/admin/users")).andExpect(status().isUnauthorized());
    }

    @Test
    void un_simple_utilisateur_recoit_403_en_json() throws Exception {
        lister(jeton("USER"), "")
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.message").value("Access denied"));
    }

    @Test
    void un_administrateur_voit_les_comptes_sans_donnee_sensible() throws Exception {
        creer(1);

        lister(jeton("ADMIN"), "")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].email").value("user00@example.com"))
                .andExpect(jsonPath("$.content[0].enabled").value(true))
                .andExpect(jsonPath("$.content[0].passwordHash").doesNotExist())
                .andExpect(jsonPath("$.content[0].phone").doesNotExist())
                .andExpect(content().string(not(containsString("password"))))
                .andExpect(content().string(not(containsString("+2126"))));
    }

    @Test
    void la_pagination_renvoie_les_bons_totaux() throws Exception {
        creer(25);
        String admin = jeton("ADMIN");

        lister(admin, "?page=0&size=10").andExpect(status().isOk())
                .andExpect(jsonPath("$.content.length()").value(10))
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.size").value(10))
                .andExpect(jsonPath("$.totalElements").value(25))
                .andExpect(jsonPath("$.totalPages").value(3));

        lister(admin, "?page=2&size=10").andExpect(status().isOk())
                .andExpect(jsonPath("$.content.length()").value(5));
    }

    @Test
    void une_page_hors_limites_renvoie_une_liste_vide() throws Exception {
        creer(25);

        lister(jeton("ADMIN"), "?page=50&size=10")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content.length()").value(0))
                .andExpect(jsonPath("$.totalElements").value(25));
    }

    @Test
    void le_tri_par_defaut_met_les_plus_recents_en_premier() throws Exception {
        creer(25);

        lister(jeton("ADMIN"), "")
                .andExpect(jsonPath("$.content[0].email").value("user24@example.com"))
                .andExpect(jsonPath("$.content[1].email").value("user23@example.com"));
    }

    @Test
    void le_tri_par_email_croissant_fonctionne() throws Exception {
        creer(25);

        lister(jeton("ADMIN"), "?sortBy=email&direction=asc")
                .andExpect(jsonPath("$.content[0].email").value("user00@example.com"));
    }

    @Test
    void des_parametres_invalides_renvoient_400_sans_details_techniques() throws Exception {
        String admin = jeton("ADMIN");

        for (String query : List.of("?size=1000", "?size=0", "?page=-1",
                "?sortBy=passwordHash", "?direction=sideways", "?page=abc")) {
            String corps = lister(admin, query)
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.status").value(400))
                    .andReturn().getResponse().getContentAsString();

            assertThat(corps).as(query).doesNotContain("java.lang").doesNotContain("passwordHash");
        }
    }

    @Test
    void la_pagination_reste_coherente_quand_les_dates_sont_identiques() throws Exception {
        for (int i = 0; i < 15; i++) {
            utilisateur(String.format("same%02d@example.com", i), DEBUT, 1);
        }
        String admin = jeton("ADMIN");

        Set<String> vus = new HashSet<>();
        for (int page = 0; page < 4; page++) {
            String corps = lister(admin, "?page=" + page + "&size=4")
                    .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
            List<String> ids = JsonPath.read(corps, "$.content[*].id");
            for (String id : ids) {
                assertThat(vus.add(id)).as("doublon %s", id).isTrue();
            }
        }
        assertThat(vus).hasSize(15);
    }

    @Test
    void les_roles_sont_affiches_dans_l_ordre_alphabetique() throws Exception {
        utilisateur("boss@example.com", DEBUT, 1, 2);

        lister(jeton("ADMIN"), "")
                .andExpect(jsonPath("$.content[0].roles[0]").value("ADMIN"))
                .andExpect(jsonPath("$.content[0].roles[1]").value("USER"));
    }

    @Test
    void le_nombre_de_requetes_sql_ne_depend_pas_de_la_taille_de_la_page() {
        creer(30);
        Statistics stats = entityManagerFactory.unwrap(SessionFactory.class).getStatistics();
        stats.setStatisticsEnabled(true);
        try {
            stats.clear();
            userService.listUsers(new UserListQuery(0, 2, null, null));
            long petite = stats.getPrepareStatementCount();

            stats.clear();
            userService.listUsers(new UserListQuery(0, 30, null, null));
            long grande = stats.getPrepareStatementCount();

            assertThat(grande).as("requêtes pour 30 comptes (petite page : %d)", petite)
                    .isLessThanOrEqualTo(petite + 1)
                    .isLessThanOrEqualTo(4);
        } finally {
            stats.setStatisticsEnabled(false);
        }
    }
}