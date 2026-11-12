package com.photoApp.auth_service.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record RefreshRequest(@NotBlank @Size(max = 200) String refreshToken) {

    public RefreshRequest {
        refreshToken = refreshToken == null ? null : refreshToken.trim();
    }

    @Override
    public String toString() {
        return "RefreshRequest[refreshToken=***]";
    }
}