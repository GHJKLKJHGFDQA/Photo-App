package com.photoApp.auth_service.exception;

public class UserNotFoundException extends RuntimeException {
    public UserNotFoundException() { super("User not found"); }
}
