package com.photoApp.auth_service.dto;

import java.util.List;
import java.util.UUID;

public record LoginResponse(UUID id, String email, List<String> roles) { }