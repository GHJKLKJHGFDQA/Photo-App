package com.photoApp.auth_service.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Pattern;

public record UserListQuery(
        @Min(0) Integer page,
        @Min(1) @Max(100) Integer size,
        @Pattern(regexp = "createdAt|email") String sortBy,
        @Pattern(regexp = "asc|desc") String direction) {

    public UserListQuery {
        page = page == null ? 0 : page;
        size = size == null ? 20 : size;
        sortBy = sortBy == null ? "createdAt" : sortBy;
        direction = direction == null ? "desc" : direction;
    }
}