package com.photoApp.auth_service.service;

import com.photoApp.auth_service.dto.TokenResponse;
import com.photoApp.auth_service.entity.RefreshToken;
import com.photoApp.auth_service.exception.InvalidRefreshTokenException;
import com.photoApp.auth_service.security.AuthUserDetails;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;

@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final TokenService tokenService;
    private final RefreshTokenService refreshTokenService;
    private final UserService userService;

    public AuthService(AuthenticationManager authenticationManager,
                       TokenService tokenService,
                       RefreshTokenService refreshTokenService,UserService userService) {
        this.authenticationManager = authenticationManager;
        this.tokenService = tokenService;
        this.refreshTokenService = refreshTokenService;
        this.userService= userService;
    }

    public TokenResponse login(String email, String rawPassword) {
        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);

        Authentication authentication = authenticationManager.authenticate(
                UsernamePasswordAuthenticationToken.unauthenticated(normalizedEmail, rawPassword));

        AuthUserDetails user = (AuthUserDetails) authentication.getPrincipal();
        TokenService.AccessToken accessToken = tokenService.generateAccessToken(user);
        RefreshTokenService.IssuedRefreshToken refreshToken = refreshTokenService.issueForNewSession(user.id());

        return TokenResponse.bearer(accessToken.value(), refreshToken.value(), accessToken.expiresInSeconds());
    }
        @Transactional
    public TokenResponse refresh(String rawRefreshToken) {
        RefreshToken consumed = refreshTokenService.consume(rawRefreshToken);

        AuthUserDetails user = userService.findActiveUser(consumed.getUserId())
                .orElseThrow(InvalidRefreshTokenException::new);

        TokenService.AccessToken accessToken = tokenService.generateAccessToken(user);
        RefreshTokenService.IssuedRefreshToken next =
                refreshTokenService.issueInFamily(user.id(), consumed.getFamilyId());

        return TokenResponse.bearer(accessToken.value(), next.value(), accessToken.expiresInSeconds());
    }
}