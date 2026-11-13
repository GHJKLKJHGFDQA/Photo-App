package com.photoApp.auth_service.exception;

public class AdminOperationConflictException extends RuntimeException {
    public AdminOperationConflictException(String message) { super(message); }
}