package com.photoApp.auth_service.exception;

public class SessionNoLongerValidException extends RuntimeException {

    public SessionNoLongerValidException() {
        super("Token subject is unknown or disabled");
    }
}