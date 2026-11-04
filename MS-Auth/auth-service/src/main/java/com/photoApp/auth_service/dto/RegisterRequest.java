package com.photoApp.auth_service.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record RegisterRequest(

        @NotBlank @Email @Size(max = 255)
        String email,

        @NotBlank @Size(min = 8, max = 72)
        String password,

        @NotBlank @Pattern(regexp = "^\\+[1-9]\\d{6,14}$",
                message = "must be in international format, e.g. +212612345678")
        String phone
) {
    public RegisterRequest {
        email = email == null ? null : email.trim();
        phone = phone == null ? null : phone.trim();
    }

    @Override
    public String toString() {
        return "RegisterRequest[email=" + email + ", password=***, phone=" + phone + "]";
    }
}