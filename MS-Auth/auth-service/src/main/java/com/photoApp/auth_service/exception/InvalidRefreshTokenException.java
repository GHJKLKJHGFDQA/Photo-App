package com.photoApp.auth_service.exception;

public class InvalidRefreshTokenException extends RuntimeException {

    public InvalidRefreshTokenException() {
        super("Refresh token is unknown, used, revoked, expired, or its owner is disabled");
    }
}