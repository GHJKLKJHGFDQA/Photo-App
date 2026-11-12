package com.photoApp.auth_service.controller;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.photoApp.auth_service.AbstractIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ProtectedRoutesIntegrationTest extends AbstractIntegrationTest {

    private static final String EMAIL = "jabir@example.com";
    private static final String PASSWORD = "motdepasse123";
    private static final String PHONE = "+212612345678";

    @Autowired MockMvc mockMvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired JwtEncoder jwtEncoder;
    @Autowired RSAKey signingKey;
    @Autowired JwtAuthenticationConverter jwtAuthenticationConverter;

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

    private String connecter() throws Exception {
        String corps = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {"email":"%s","password":"%s"}
                            """.formatted(EMAIL, PASSWORD)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(corps, "$.accessToken");
    }

    private ResultActions moi(String token) throws Exception {
        return mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + token));
    }

    private void assertRefus401(ResultActions result) throws Exception {
        result.andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer"))
                .andExpect(jsonPath("$.message").value("Authentication required"));
    }

    private String tokenEmisParSpring(String issuer, Instant emisA, Instant expireA) {
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .subject(UUID.randomUUID().toString())
                .issuedAt(emisA)
                .expiresAt(expireA)
                .id(UUID.randomUUID().toString())
                .claim("roles", List.of("USER"))
                .build();
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).build();
        return jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    private JWTClaimsSet claimsValides() {
        Instant now = Instant.now();
        return new JWTClaimsSet.Builder()
                .issuer("photo-auth")
                .subject(UUID.randomUUID().toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(900)))
                .claim("roles", List.of("ADMIN"))
                .build();
    }

    @Test
    void sans_token_la_reponse_est_un_401_json() throws Exception {
        assertRefus401(mockMvc.perform(get("/users/me")));
    }

    @Test
    void un_token_valide_donne_acces_au_profil_sans_donnees_sensibles() throws Exception {
        moi(connecter())
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(EMAIL))
                .andExpect(jsonPath("$.roles[0]").value("USER"))
                .andExpect(jsonPath("$.passwordHash").doesNotExist())
                .andExpect(content().string(not(containsString("$2"))));
    }

    @Test
    void un_token_absurde_est_refuse() throws Exception {
        assertRefus401(moi("n-importe-quoi"));
    }

    @Test
    void un_token_expire_est_refuse() throws Exception {
        Instant now = Instant.now();
        assertRefus401(moi(tokenEmisParSpring("photo-auth", now.minusSeconds(7200), now.minusSeconds(3600))));
    }

    @Test
    void un_mauvais_emetteur_est_refuse() throws Exception {
        Instant now = Instant.now();
        assertRefus401(moi(tokenEmisParSpring("quelqu-un-d-autre", now, now.plusSeconds(900))));
    }

    @Test
    void une_signature_d_une_autre_cle_est_refusee() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair autre = generator.generateKeyPair();

        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claimsValides());
        jwt.sign(new RSASSASigner(autre.getPrivate()));

        assertRefus401(moi(jwt.serialize()));
    }

    @Test
    void un_contenu_modifie_apres_signature_est_refuse() throws Exception {
        String[] parts = connecter().split("\\.");
        String payload = Base64URL.from(parts[1]).decodeToString().replace("\"USER\"", "\"ADMIN\"");
        String forge = parts[0] + "." + Base64URL.encode(payload) + "." + parts[2];

        assertRefus401(moi(forge));
    }

    @Test
    void un_token_sans_signature_alg_none_est_refuse() throws Exception {
        assertRefus401(moi(new PlainJWT(claimsValides()).serialize()));
    }

    @Test
    void un_compte_desactive_perd_l_acces_meme_avec_un_token_encore_valide() throws Exception {
        String token = connecter();
        jdbc.update("UPDATE users SET enabled = false WHERE email = ?", EMAIL);

        assertRefus401(moi(token));
    }

    @Test
    void les_roles_du_token_deviennent_des_autorites_spring() {
        Jwt jwt = Jwt.withTokenValue("t")
                .header("alg", "RS256")
                .subject("x")
                .claim("roles", List.of("ADMIN", "USER"))
                .build();

                assertThat(jwtAuthenticationConverter.convert(jwt).getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .filteredOn(a -> a.startsWith("ROLE_"))
                .containsExactlyInAnyOrder("ROLE_ADMIN", "ROLE_USER");
    }
}