package com.photoApp.auth_service.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record UserProfileResponse(UUID id, String email, String phone, List<String> roles, Instant createdAt) { }