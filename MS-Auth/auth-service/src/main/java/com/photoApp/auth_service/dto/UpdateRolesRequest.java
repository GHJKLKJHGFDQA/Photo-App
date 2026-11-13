package com.photoApp.auth_service.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.Set;

public record UpdateRolesRequest(
        @NotNull @Size(min = 1, max = 10) Set<@NotBlank @Size(max = 30) String> roles) { }