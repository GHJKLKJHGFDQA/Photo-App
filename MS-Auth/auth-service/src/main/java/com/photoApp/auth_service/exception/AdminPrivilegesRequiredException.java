package com.photoApp.auth_service.exception;

public class AdminPrivilegesRequiredException extends RuntimeException {
    public AdminPrivilegesRequiredException() { super("Caller is not an active administrator"); }
}
