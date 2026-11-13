package com.photoApp.auth_service.service;

import com.photoApp.auth_service.dto.AdminUserResponse;
import com.photoApp.auth_service.dto.PageResponse;
import com.photoApp.auth_service.dto.UserListQuery;
import com.photoApp.auth_service.dto.UserProfileResponse;
import com.photoApp.auth_service.entity.Role;
import com.photoApp.auth_service.entity.User;
import com.photoApp.auth_service.exception.EmailAlreadyUsedException;
import com.photoApp.auth_service.exception.SessionNoLongerValidException;
import com.photoApp.auth_service.repository.RoleRepository;
import com.photoApp.auth_service.repository.UserRepository;
import com.photoApp.auth_service.security.AuthUserDetails;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;

    public UserService(UserRepository userRepository,
                       RoleRepository roleRepository,
                       PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public User register(String email, String rawPassword, String phone) {
        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);

        if (userRepository.existsByEmail(normalizedEmail)) {
            throw new EmailAlreadyUsedException();
        }

        Role userRole = roleRepository.findByName("USER")
                .orElseThrow(() -> new IllegalStateException("Role USER missing: was V1 applied?"));

        User user = new User(normalizedEmail, passwordEncoder.encode(rawPassword), phone.trim());
        user.addRole(userRole);

        try {
            return userRepository.saveAndFlush(user);
        } catch (DataIntegrityViolationException e) {
            throw new EmailAlreadyUsedException();
        }
    }
        @Transactional(readOnly = true)
    public UserProfileResponse profile(UUID userId) {
        User user = userRepository.findById(userId)
                .filter(User::isEnabled)
                .orElseThrow(SessionNoLongerValidException::new);

        List<String> roles = user.getRoles().stream().map(Role::getName).sorted().toList();
        return new UserProfileResponse(user.getId(), user.getEmail(), user.getPhone(), roles, user.getCreatedAt());
    }
        @Transactional(readOnly = true)
    public Optional<AuthUserDetails> findActiveUser(UUID userId) {
        return userRepository.findById(userId).filter(User::isEnabled).map(AuthUserDetails::from);
    }
        @Transactional(readOnly = true)
    public PageResponse<AdminUserResponse> listUsers(UserListQuery query) {
        Sort sort = Sort.by(Sort.Direction.fromString(query.direction()), query.sortBy())
                .and(Sort.by(Sort.Direction.ASC, "id"));

        Page<User> page = userRepository.findAll(PageRequest.of(query.page(), query.size(), sort));

        return new PageResponse<>(
                page.getContent().stream().map(AdminUserResponse::from).toList(),
                page.getNumber(), page.getSize(), page.getTotalElements(), page.getTotalPages());
    }
}