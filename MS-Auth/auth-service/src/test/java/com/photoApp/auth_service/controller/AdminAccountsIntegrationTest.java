package com.photoApp.auth_service.controller;

import com.photoApp.auth_service.AbstractIntegrationTest;
import com.photoApp.auth_service.entity.User;
import com.photoApp.auth_service.exception.InvalidRefreshTokenException;
import com.photoApp.auth_service.security.AuthUserDetails;
import com.photoApp.auth_service.service.AdminLock;
import com.photoApp.auth_service.service.AuthService;
import com.photoApp.auth_service.service.TokenService;
import com.photoApp.auth_service.service.UserService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.AuthenticationException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AdminAccountsIntegrationTest extends AbstractIntegrationTest {

    @Autowired MockMvc mockMvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired TokenService tokenService;
    @Autowired UserService userService;
    @Autowired AuthService authService;
    @Autowired AdminLock adminLock;
    @Autowired PlatformTransactionManager transactionManager;

    @BeforeEach
    void vider() {
        jdbc.update("DELETE FROM users");
    }

    private UUID compte(String email, String... roles) {
        UUID id = jdbc.queryForObject(
                "INSERT INTO users (email, password_hash, phone) VALUES (?, 'x', '+212600000000') RETURNING id",
                UUID.class, email);
        for (String role : roles) {
            jdbc.update("INSERT INTO user_roles (user_id, role_id) SELECT ?, id FROM roles WHERE name = ?", id, role);
        }
        return id;
    }

    private String jeton(UUID id, String... roles) {
        return tokenService.generateAccessToken(
                new AuthUserDetails(id, "caller@example.com", "x", true, Set.of(roles))).value();
    }

    private ResultActions envoyer(MockHttpServletRequestBuilder requete, String token, String corps) throws Exception {
        requete.contentType(MediaType.APPLICATION_JSON).content(corps);
        if (token != null) {
            requete.header("Authorization", "Bearer " + token);
        }
        return mockMvc.perform(requete);
    }

    private ResultActions statut(String token, Object cible, boolean enabled) throws Exception {
        return envoyer(patch("/admin/users/" + cible + "/status"), token, "{\"enabled\":" + enabled + "}");
    }

    private ResultActions roles(String token, Object cible, String rolesJson) throws Exception {
        return envoyer(put("/admin/users/" + cible + "/roles"), token, "{\"roles\":" + rolesJson + "}");
    }

    private boolean actif(UUID id) {
        return jdbc.queryForObject("SELECT enabled FROM users WHERE id = ?", Boolean.class, id);
    }

    private List<String> rolesEnBase(UUID id) {
        return jdbc.queryForList("SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
                + "WHERE ur.user_id = ? ORDER BY r.name", String.class, id);
    }

    private long adminsActifs() {
        return jdbc.queryForObject("SELECT count(*) FROM users u JOIN user_roles ur ON ur.user_id = u.id "
                + "JOIN roles r ON r.id = ur.role_id WHERE r.name = 'ADMIN' AND u.enabled", Long.class);
    }

    private int[] course(Callable<ResultActions> premier, Callable<ResultActions> second) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            CountDownLatch depart = new CountDownLatch(1);
            Future<Integer> f1 = pool.submit(() -> {
                depart.await();
                return premier.call().andReturn().getResponse().getStatus();
            });
            Future<Integer> f2 = pool.submit(() -> {
                depart.await();
                return second.call().andReturn().getResponse().getStatus();
            });
            depart.countDown();
            return new int[] {f1.get(), f2.get()};
        } finally {
            pool.shutdown();
        }
    }

    @Test
    void sans_jeton_les_deux_routes_renvoient_401() throws Exception {
        statut(null, UUID.randomUUID(), true).andExpect(status().isUnauthorized());
        roles(null, UUID.randomUUID(), "[\"USER\"]").andExpect(status().isUnauthorized());
    }

    @Test
    void un_simple_utilisateur_recoit_403_sur_les_deux_routes() throws Exception {
        UUID cible = compte("cible@example.com", "USER");
        String token = jeton(compte("simple@example.com", "USER"), "USER");

        statut(token, cible, false).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.message").value("Access denied"));
        roles(token, cible, "[\"USER\",\"ADMIN\"]").andExpect(status().isForbidden());

        assertThat(actif(cible)).isTrue();
        assertThat(rolesEnBase(cible)).containsExactly("USER");
    }

    @Test
    void un_admin_peut_desactiver_puis_reactiver_un_compte() throws Exception {
        UUID admin = compte("admin@example.com", "USER", "ADMIN");
        UUID cible = compte("cible@example.com", "USER");
        String token = jeton(admin, "ADMIN");

        statut(token, cible, false).andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(cible.toString()))
                .andExpect(jsonPath("$.enabled").value(false))
                .andExpect(jsonPath("$.passwordHash").doesNotExist());
        assertThat(actif(cible)).isFalse();

        statut(token, cible, true).andExpect(status().isOk()).andExpect(jsonPath("$.enabled").value(true));
        assertThat(actif(cible)).isTrue();
    }

    @Test
    void desactiver_un_compte_coupe_toutes_ses_sessions() throws Exception {
        UUID admin = compte("admin@example.com", "USER", "ADMIN");
        User victime = userService.register("victime@example.com", "motdepasse123", "+212611111111");
        String session1 = authService.login("victime@example.com", "motdepasse123").refreshToken();
        String session2 = authService.login("victime@example.com", "motdepasse123").refreshToken();

        statut(jeton(admin, "ADMIN"), victime.getId(), false).andExpect(status().isOk());

        assertThat(jdbc.queryForObject(
                "SELECT count(*) FROM refresh_tokens WHERE user_id = ? AND NOT revoked",
                Long.class, victime.getId())).isZero();
        assertThatThrownBy(() -> authService.refresh(session1)).isInstanceOf(InvalidRefreshTokenException.class);
        assertThatThrownBy(() -> authService.refresh(session2)).isInstanceOf(InvalidRefreshTokenException.class);
        assertThatThrownBy(() -> authService.login("victime@example.com", "motdepasse123"))
                .isInstanceOf(AuthenticationException.class);
    }

    @Test
    void reactiver_un_compte_ne_ressuscite_pas_ses_anciennes_sessions() throws Exception {
        UUID admin = compte("admin@example.com", "USER", "ADMIN");
        User victime = userService.register("victime@example.com", "motdepasse123", "+212611111111");
        String ancienne = authService.login("victime@example.com", "motdepasse123").refreshToken();
        String token = jeton(admin, "ADMIN");

        statut(token, victime.getId(), false).andExpect(status().isOk());
        statut(token, victime.getId(), true).andExpect(status().isOk());

        assertThatThrownBy(() -> authService.refresh(ancienne)).isInstanceOf(InvalidRefreshTokenException.class);
        assertThat(authService.login("victime@example.com", "motdepasse123").accessToken()).isNotBlank();
    }

    @Test
    void un_admin_ne_peut_ni_se_desactiver_ni_retirer_son_propre_role_admin() throws Exception {
        UUID admin = compte("admin@example.com", "USER", "ADMIN");
        String token = jeton(admin, "ADMIN");

        statut(token, admin, false).andExpect(status().isConflict()).andExpect(jsonPath("$.status").value(409));
        roles(token, admin, "[\"USER\"]").andExpect(status().isConflict());

        assertThat(actif(admin)).isTrue();
        assertThat(rolesEnBase(admin)).containsExactly("ADMIN", "USER");
    }

    @Test
    void le_changement_de_roles_remplace_l_ensemble_et_est_idempotent() throws Exception {
        UUID admin = compte("admin@example.com", "USER", "ADMIN");
        UUID cible = compte("cible@example.com", "USER");
        String token = jeton(admin, "ADMIN");

        roles(token, cible, "[\"USER\",\"ADMIN\"]").andExpect(status().isOk())
                .andExpect(jsonPath("$.roles[0]").value("ADMIN"))
                .andExpect(jsonPath("$.roles[1]").value("USER"));
        assertThat(rolesEnBase(cible)).containsExactly("ADMIN", "USER");

        roles(token, cible, "[\"USER\"]").andExpect(status().isOk())
                .andExpect(jsonPath("$.roles.length()").value(1));
        roles(token, cible, "[\"USER\"]").andExpect(status().isOk());
        assertThat(rolesEnBase(cible)).containsExactly("USER");
    }

    @Test
    void des_corps_invalides_renvoient_400_sans_modifier_les_donnees() throws Exception {
        UUID admin = compte("admin@example.com", "USER", "ADMIN");
        UUID cible = compte("cible@example.com", "USER");
        String token = jeton(admin, "ADMIN");

        for (String candidat : List.of("[]", "[\"ADMIN\"]", "[\"USER\",\"SUPERUSER\"]",
                "[\"user\"]", "[null]", "[\"\"]")) {
            String corps = roles(token, cible, candidat)
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.status").value(400))
                    .andReturn().getResponse().getContentAsString();
            assertThat(corps).as(candidat).doesNotContain("SUPERUSER");
        }
        envoyer(patch("/admin/users/" + cible + "/status"), token, "{}").andExpect(status().isBadRequest());

        assertThat(rolesEnBase(cible)).containsExactly("USER");
        assertThat(actif(cible)).isTrue();
    }

    @Test
    void une_cible_inconnue_renvoie_404() throws Exception {
        String token = jeton(compte("admin@example.com", "USER", "ADMIN"), "ADMIN");
        UUID inconnu = UUID.randomUUID();

        statut(token, inconnu, false).andExpect(status().isNotFound());
        roles(token, inconnu, "[\"USER\"]").andExpect(status().isNotFound());
    }

    @Test
    void un_identifiant_qui_n_est_pas_un_uuid_renvoie_400_sans_details_techniques() throws Exception {
        String token = jeton(compte("admin@example.com", "USER", "ADMIN"), "ADMIN");

        String corps = statut(token, "pas-un-uuid", false)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fields[0].field").value("id"))
                .andReturn().getResponse().getContentAsString();

        assertThat(corps).doesNotContain("java.lang").doesNotContain("pas-un-uuid");
    }

    @Test
    void les_droits_sont_relus_en_base_et_pas_lus_dans_le_jeton() throws Exception {
        UUID admin = compte("admin@example.com", "USER", "ADMIN");
        UUID cible = compte("cible@example.com", "USER");
        String token = jeton(admin, "ADMIN");

        jdbc.update("DELETE FROM user_roles WHERE user_id = ? AND role_id = 2", admin);
        statut(token, cible, false).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.message").value("Access denied"));
        roles(token, cible, "[\"USER\",\"ADMIN\"]").andExpect(status().isForbidden());

        jdbc.update("INSERT INTO user_roles (user_id, role_id) VALUES (?, 2)", admin);
        jdbc.update("UPDATE users SET enabled = false WHERE id = ?", admin);
        statut(token, cible, false).andExpect(status().isForbidden());

        assertThat(actif(cible)).isTrue();
        assertThat(rolesEnBase(cible)).containsExactly("USER");
    }

    @Test
    void un_appelant_inconnu_recoit_403_avant_tout_404() throws Exception {
        String tokenSansCompte = jeton(UUID.randomUUID(), "ADMIN");

        statut(tokenSansCompte, UUID.randomUUID(), false).andExpect(status().isForbidden());
    }

    @Test
    void deux_admins_qui_se_retrogradent_en_meme_temps_ne_laissent_jamais_zero_admin() throws Exception {
        for (int i = 0; i < 20; i++) {
            jdbc.update("DELETE FROM users");
            UUID a = compte("a@example.com", "USER", "ADMIN");
            UUID b = compte("b@example.com", "USER", "ADMIN");
            String ta = jeton(a, "ADMIN");
            String tb = jeton(b, "ADMIN");

            int[] codes = course(() -> roles(ta, b, "[\"USER\"]"), () -> roles(tb, a, "[\"USER\"]"));

            assertThat(codes).as("itération %d", i).containsExactlyInAnyOrder(200, 403);
            assertThat(adminsActifs()).as("itération %d", i).isEqualTo(1L);
        }
    }

    @Test
    void deux_admins_qui_se_desactivent_en_meme_temps_ne_laissent_jamais_zero_admin() throws Exception {
        for (int i = 0; i < 20; i++) {
            jdbc.update("DELETE FROM users");
            UUID a = compte("a@example.com", "USER", "ADMIN");
            UUID b = compte("b@example.com", "USER", "ADMIN");
            String ta = jeton(a, "ADMIN");
            String tb = jeton(b, "ADMIN");

            int[] codes = course(() -> statut(ta, b, false), () -> statut(tb, a, false));

            assertThat(codes).as("itération %d", i).containsExactlyInAnyOrder(200, 403);
            assertThat(adminsActifs()).as("itération %d", i).isEqualTo(1L);
        }
    }

    @Test
    void le_verrou_applicatif_tient_jusqu_a_la_fin_de_la_transaction() {
        new TransactionTemplate(transactionManager).executeWithoutResult(statutTx -> {
            adminLock.acquire();
            assertThat(verrouObtenableDepuisUneAutreConnexion()).isFalse();
        });

        assertThat(verrouObtenableDepuisUneAutreConnexion()).isTrue();
    }

    private boolean verrouObtenableDepuisUneAutreConnexion() {
        return CompletableFuture.supplyAsync(() ->
                jdbc.queryForObject("SELECT pg_try_advisory_xact_lock(?)", Boolean.class, AdminLock.KEY)).join();
    }
}