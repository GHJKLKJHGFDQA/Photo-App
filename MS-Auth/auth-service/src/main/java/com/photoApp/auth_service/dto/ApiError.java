package com.photoApp.auth_service.dto;

import java.util.List;

public record ApiError(int status, String error, String message, List<FieldViolation> fields) {

    public record FieldViolation(String field, String message) { }

    public static ApiError of(int status, String error, String message) {
        return new ApiError(status, error, message, List.of());
    }
}