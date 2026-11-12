package com.photoApp.auth_service.controller;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import com.photoApp.auth_service.AbstractIntegrationTest;
import com.photoApp.auth_service.security.AuthUserDetails;
import com.photoApp.auth_service.service.TokenService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class JwksIntegrationTest extends AbstractIntegrationTest {

    @Autowired MockMvc mockMvc;
    @Autowired RSAKey signingKey;
    @Autowired TokenService tokenService;

    @Test
    void la_cle_publique_est_accessible_sans_authentification() throws Exception {
        mockMvc.perform(get("/.well-known/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys.length()").value(1))
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].alg").value("RS256"))
                .andExpect(jsonPath("$.keys[0].use").value("sig"))
                .andExpect(jsonPath("$.keys[0].kid").value(signingKey.getKeyID()))
                .andExpect(jsonPath("$.keys[0].n").isNotEmpty())
                .andExpect(jsonPath("$.keys[0].e").isNotEmpty());
    }

    @Test
    void aucun_parametre_prive_n_est_publie() throws Exception {
        for (String champ : List.of("d", "p", "q", "dp", "dq", "qi")) {
            mockMvc.perform(get("/.well-known/jwks.json"))
                    .andExpect(jsonPath("$.keys[0]." + champ).doesNotExist());
        }
    }

    @Test
    void un_service_externe_peut_verifier_nos_tokens_avec_le_seul_jwks() throws Exception {
        String jwks = mockMvc.perform(get("/.well-known/jwks.json"))
                .andReturn().getResponse().getContentAsString();
        String token = tokenService.generateAccessToken(
                new AuthUserDetails(UUID.randomUUID(), "a@b.com", "x", true, Set.of("USER"))).value();
        SignedJWT jwt = SignedJWT.parse(token);

        JWK cle = JWKSet.parse(jwks).getKeyByKeyId(jwt.getHeader().getKeyID());

        assertThat(cle).isNotNull();
        assertThat(jwt.verify(new RSASSAVerifier(((RSAKey) cle).toRSAPublicKey()))).isTrue();
    }
}