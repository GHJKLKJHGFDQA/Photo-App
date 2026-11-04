package com.photoApp.auth_service.security;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PasswordEncoderTest {

    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

    @Test
    void chaque_hash_est_different_grace_au_sel() {
        String h1 = encoder.encode("motdepasse123");
        String h2 = encoder.encode("motdepasse123");

        assertNotEquals(h1, h2);
        assertTrue(encoder.matches("motdepasse123", h1));
        assertTrue(encoder.matches("motdepasse123", h2));
    }

    @Test
    void le_hash_a_le_format_attendu() {
        String hash = encoder.encode("motdepasse123");

        assertTrue(hash.startsWith("$2"));
        assertEquals(60, hash.length());
    }

    @Test
    void un_mauvais_mot_de_passe_est_refuse() {
        String hash = encoder.encode("motdepasse123");

        assertFalse(encoder.matches("autre-mot-de-passe", hash));
    }
}