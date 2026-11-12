package com.photoApp.auth_service.service;

import com.photoApp.auth_service.dto.TokenResponse;
import com.photoApp.auth_service.entity.RefreshToken;
import com.photoApp.auth_service.security.AuthUserDetails;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Optional;

@Service
public class SessionService {

    private static final Logger log = LoggerFactory.getLogger(SessionService.class);

    private final RefreshTokenService refreshTokenService;
    private final UserService userService;
    private final TokenService tokenService;

    public SessionService(RefreshTokenService refreshTokenService,
                          UserService userService,
                          TokenService tokenService) {
        this.refreshTokenService = refreshTokenService;
        this.userService = userService;
        this.tokenService = tokenService;
    }

    /**
     * Renvoie un Optional vide quand le jeton est refusé. La transaction est alors VALIDÉE quand même :
     * seule une exception provoque un rollback, jamais une valeur de retour.
     */
    @Transactional
    public Optional<TokenResponse> rotate(String rawRefreshToken) {
        Optional<RefreshToken> found = refreshTokenService.lockByRawToken(rawRefreshToken);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        RefreshToken token = found.get();

        if (token.isRevoked()) {
            return Optional.empty();
        }

        if (token.isUsed()) {
            int revoked = refreshTokenService.revokeFamily(token.getFamilyId());
            log.warn("Refresh token reuse detected: userId={} familyId={} revokedTokens={}",
                    token.getUserId(), token.getFamilyId(), revoked);
            return Optional.empty();
        }

        if (!token.getExpiresAt().isAfter(Instant.now())) {
            return Optional.empty();
        }

        Optional<AuthUserDetails> user = userService.findActiveUser(token.getUserId());
        if (user.isEmpty()) {
            return Optional.empty();
        }

        token.markUsed();
        TokenService.AccessToken access = tokenService.generateAccessToken(user.get());
        RefreshTokenService.IssuedRefreshToken next =
                refreshTokenService.issueInFamily(user.get().id(), token.getFamilyId());

        return Optional.of(TokenResponse.bearer(access.value(), next.value(), access.expiresInSeconds()));
    }
        @Transactional
    public void logout(String rawRefreshToken) {
        refreshTokenService.findByRawToken(rawRefreshToken).ifPresent(token -> {
            int revoked = refreshTokenService.revokeFamily(token.getFamilyId());
            log.info("Session logged out: userId={} familyId={} revokedTokens={}",
                    token.getUserId(), token.getFamilyId(), revoked);
        });
    }
}