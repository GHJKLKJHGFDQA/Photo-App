package com.photoApp.auth_service.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record RefreshTokenRequest(@NotBlank @Size(max = 200) String refreshToken) {

    public RefreshTokenRequest {
        refreshToken = refreshToken == null ? null : refreshToken.trim();
    }

    @Override
    public String toString() {
        return "RefreshTokenRequest[refreshToken=***]";
    }
}