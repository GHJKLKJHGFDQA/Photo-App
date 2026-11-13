package com.photoApp.auth_service.dto;

import com.photoApp.auth_service.entity.Role;
import com.photoApp.auth_service.entity.User;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record AdminUserResponse(UUID id, String email, boolean enabled, List<String> roles, Instant createdAt) {

    public static AdminUserResponse from(User user) {
        return new AdminUserResponse(
                user.getId(),
                user.getEmail(),
                user.isEnabled(),
                user.getRoles().stream().map(Role::getName).sorted().toList(),
                user.getCreatedAt());
    }
}

