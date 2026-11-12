package com.photoApp.auth_service.service;

import com.photoApp.auth_service.entity.RefreshToken;
import com.photoApp.auth_service.exception.InvalidRefreshTokenException;
import com.photoApp.auth_service.repository.RefreshTokenRepository;
import com.photoApp.auth_service.security.JwtProperties;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;

@Service
public class RefreshTokenService {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int TOKEN_BYTES = 32;

    private final RefreshTokenRepository repository;
    private final JwtProperties properties;

    public RefreshTokenService(RefreshTokenRepository repository, JwtProperties properties) {
        this.repository = repository;
        this.properties = properties;
    }

    public IssuedRefreshToken issueForNewSession(UUID userId) {
        return issueInFamily(userId, UUID.randomUUID());
    }

    public IssuedRefreshToken issueInFamily(UUID userId, UUID familyId) {
        byte[] bytes = new byte[TOKEN_BYTES];
        RANDOM.nextBytes(bytes);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);

        Instant expiresAt = Instant.now().plus(properties.refreshTokenTtl());
        repository.save(new RefreshToken(userId, familyId, hash(rawToken), expiresAt));

        return new IssuedRefreshToken(rawToken, properties.refreshTokenTtl().toSeconds());
    }

    public String hash(String rawToken) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    public record IssuedRefreshToken(String value, long expiresInSeconds) {
        @Override
        public String toString() {
            return "IssuedRefreshToken[value=***, expiresInSeconds=" + expiresInSeconds + "]";
        }
    }
        @Transactional(propagation = Propagation.MANDATORY)
    public Optional<RefreshToken> lockByRawToken(String rawToken) {
        return repository.findByTokenHashForUpdate(hash(rawToken));
    }

        @Transactional(propagation = Propagation.MANDATORY)
    public Optional<RefreshToken> findByRawToken(String rawToken) {
        return repository.findByTokenHash(hash(rawToken));
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public int revokeFamily(UUID familyId) {
        repository.lockFamily(familyId);
        return repository.revokeFamily(familyId);
    }
}
