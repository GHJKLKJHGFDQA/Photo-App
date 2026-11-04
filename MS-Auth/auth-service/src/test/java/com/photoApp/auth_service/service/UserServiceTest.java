package com.photoApp.auth_service.service;

import com.photoApp.auth_service.entity.Role;
import com.photoApp.auth_service.entity.User;
import com.photoApp.auth_service.exception.EmailAlreadyUsedException;
import com.photoApp.auth_service.repository.RoleRepository;
import com.photoApp.auth_service.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserServiceTest {

    @Mock UserRepository userRepository;
    @Mock RoleRepository roleRepository;
    @Mock PasswordEncoder passwordEncoder;
    @InjectMocks UserService userService;

    @Test
    void normalise_l_email_hache_le_mot_de_passe_et_attribue_le_role_user() {
        Role userRole = mock(Role.class);
        when(userRepository.existsByEmail("jabir@example.com")).thenReturn(false);
        when(roleRepository.findByName("USER")).thenReturn(Optional.of(userRole));
        when(passwordEncoder.encode("motdepasse123")).thenReturn("HASH");
        when(userRepository.saveAndFlush(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

        User saved = userService.register("  Jabir@Example.COM ", "motdepasse123", " +212612345678 ");

        assertEquals("jabir@example.com", saved.getEmail());
        assertEquals("HASH", saved.getPasswordHash());
        assertNotEquals("motdepasse123", saved.getPasswordHash());
        assertEquals("+212612345678", saved.getPhone());
        assertTrue(saved.isEnabled());
        assertTrue(saved.getRoles().contains(userRole));
    }

    @Test
    void refuse_un_email_deja_utilise_sans_rien_enregistrer() {
        when(userRepository.existsByEmail("jabir@example.com")).thenReturn(true);

        assertThrows(EmailAlreadyUsedException.class,
                () -> userService.register("Jabir@Example.com", "motdepasse123", "+212612345678"));

        verify(userRepository, never()).saveAndFlush(any());
    }

    @Test
    void traduit_une_violation_d_unicite_de_la_base_en_email_deja_utilise() {
        when(userRepository.existsByEmail("jabir@example.com")).thenReturn(false);
        when(roleRepository.findByName("USER")).thenReturn(Optional.of(mock(Role.class)));
        when(passwordEncoder.encode("motdepasse123")).thenReturn("HASH");
        when(userRepository.saveAndFlush(any(User.class)))
                .thenThrow(new DataIntegrityViolationException("duplicate key"));

        assertThrows(EmailAlreadyUsedException.class,
                () -> userService.register("jabir@example.com", "motdepasse123", "+212612345678"));
    }
}