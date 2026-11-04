package com.photoApp.auth_service.controller;

import com.photoApp.auth_service.dto.LoginRequest;
import com.photoApp.auth_service.dto.LoginResponse;
import com.photoApp.auth_service.dto.RegisterRequest;
import com.photoApp.auth_service.dto.RegisterResponse;
import com.photoApp.auth_service.entity.User;
import com.photoApp.auth_service.security.AuthUserDetails;
import com.photoApp.auth_service.service.AuthService;
import com.photoApp.auth_service.service.UserService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final UserService userService;
    private final AuthService authService;

    public AuthController(UserService userService, AuthService authService) {
        this.userService = userService;
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<RegisterResponse> register(@Valid @RequestBody RegisterRequest request) {
        User user = userService.register(request.email(), request.password(), request.phone());
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(new RegisterResponse(user.getId(), user.getEmail()));
    }

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request) {
        AuthUserDetails user = authService.login(request.email(), request.password());
        return new LoginResponse(user.id(), user.email(), user.roles().stream().sorted().toList());
    }
}