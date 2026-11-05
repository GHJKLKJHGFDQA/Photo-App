package com.photoApp.auth_service.service;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.photoApp.auth_service.AbstractIntegrationTest;
import com.photoApp.auth_service.security.AuthUserDetails;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class TokenServiceTest extends AbstractIntegrationTest {

    @Autowired TokenService tokenService;
    @Autowired RSAKey signingKey;

    private final AuthUserDetails user =
            new AuthUserDetails(UUID.randomUUID(), "jabir@example.com", "hash", true, Set.of("USER"));

    private String emettre() {
        return tokenService.generateAccessToken(user).value();
    }

    @Test
    void l_en_tete_annonce_rs256_et_porte_l_identifiant_de_la_cle() throws Exception {
        SignedJWT jwt = SignedJWT.parse(emettre());

        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(jwt.getHeader().getKeyID()).isNotBlank().isEqualTo(signingKey.getKeyID());
    }

    @Test
    void la_signature_se_verifie_avec_la_cle_publique_seule() throws Exception {
        SignedJWT jwt = SignedJWT.parse(emettre());

        assertThat(jwt.verify(new RSASSAVerifier(signingKey.toRSAPublicKey()))).isTrue();
    }

    @Test
    void les_claims_contiennent_ce_qu_on_attend_et_rien_de_sensible() throws Exception {
        JWTClaimsSet claims = SignedJWT.parse(emettre()).getJWTClaimsSet();

        assertThat(claims.getIssuer()).isEqualTo("photo-auth");
        assertThat(claims.getSubject()).isEqualTo(user.id().toString());
        assertThat(claims.getStringListClaim("roles")).containsExactly("USER");
        assertThat(claims.getJWTID()).isNotBlank();
        assertThat(claims.getExpirationTime().getTime() - claims.getIssueTime().getTime()).isEqualTo(900_000L);
        assertThat(claims.getClaims()).doesNotContainKeys("email", "password", "phone");
    }

    @Test
    void deux_tokens_n_ont_jamais_le_meme_identifiant() throws Exception {
        String jti1 = SignedJWT.parse(emettre()).getJWTClaimsSet().getJWTID();
        String jti2 = SignedJWT.parse(emettre()).getJWTClaimsSet().getJWTID();

        assertThat(jti1).isNotEqualTo(jti2);
    }

    @Test
    void un_token_dont_le_contenu_est_modifie_est_rejete() throws Exception {
        String token = emettre();
        String[] parts = token.split("\\.");

        String payload = Base64URL.from(parts[1]).decodeToString().replace("\"USER\"", "\"ADMIN\"");
        String forge = parts[0] + "." + Base64URL.encode(payload) + "." + parts[2];

        assertThat(forge).isNotEqualTo(token);
        assertThat(SignedJWT.parse(forge).verify(new RSASSAVerifier(signingKey.toRSAPublicKey()))).isFalse();
    }

    @Test
    void une_autre_cle_ne_peut_pas_valider_la_signature() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair autre = generator.generateKeyPair();

        SignedJWT jwt = SignedJWT.parse(emettre());

        assertThat(jwt.verify(new RSASSAVerifier((RSAPublicKey) autre.getPublic()))).isFalse();
    }
}