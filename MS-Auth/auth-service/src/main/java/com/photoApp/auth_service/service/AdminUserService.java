package com.photoApp.auth_service.service;

import com.photoApp.auth_service.dto.AdminUserResponse;
import com.photoApp.auth_service.entity.Role;
import com.photoApp.auth_service.entity.User;
import com.photoApp.auth_service.exception.AdminOperationConflictException;
import com.photoApp.auth_service.exception.AdminPrivilegesRequiredException;
import com.photoApp.auth_service.exception.InvalidRolesException;
import com.photoApp.auth_service.exception.UserNotFoundException;
import com.photoApp.auth_service.repository.RefreshTokenRepository;
import com.photoApp.auth_service.repository.RoleRepository;
import com.photoApp.auth_service.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
public class AdminUserService {

    private static final Logger log = LoggerFactory.getLogger(AdminUserService.class);
    private static final String ADMIN = "ADMIN";
    private static final String USER = "USER";

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final AdminLock adminLock;

    public AdminUserService(UserRepository userRepository, RoleRepository roleRepository,
                            RefreshTokenRepository refreshTokenRepository, AdminLock adminLock) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.adminLock = adminLock;
    }

    @Transactional
    public AdminUserResponse setEnabled(UUID callerId, UUID targetId, boolean enabled) {
        adminLock.acquire();
        User caller = requireActiveAdmin(callerId);
        User target = userRepository.findById(targetId).orElseThrow(UserNotFoundException::new);

        if (!enabled && caller.getId().equals(target.getId())) {
            throw new AdminOperationConflictException("Administrators cannot disable their own account");
        }

        target.setEnabled(enabled);

        int revoked = 0;
        if (!enabled) {
            refreshTokenRepository.lockByUserId(target.getId());
            revoked = refreshTokenRepository.revokeAllForUser(target.getId());
        }
        ensureAnActiveAdminRemains();

        log.info("Account status changed: adminId={} targetId={} enabled={} revokedTokens={}",
                callerId, targetId, enabled, revoked);
        return AdminUserResponse.from(target);
    }

    @Transactional
    public AdminUserResponse setRoles(UUID callerId, UUID targetId, Set<String> roleNames) {
        adminLock.acquire();
        User caller = requireActiveAdmin(callerId);
        User target = userRepository.findById(targetId).orElseThrow(UserNotFoundException::new);

        if (!roleNames.contains(USER)) {
            throw new InvalidRolesException("the USER role is required");
        }
        List<Role> roles = roleRepository.findByNameIn(roleNames);
        if (roles.size() != roleNames.size()) {
            throw new InvalidRolesException("contains an unknown role");
        }
        if (caller.getId().equals(target.getId()) && !roleNames.contains(ADMIN)) {
            throw new AdminOperationConflictException("Administrators cannot remove their own ADMIN role");
        }

        Set<String> before = target.getRoles().stream().map(Role::getName)
                .collect(Collectors.toCollection(TreeSet::new));
        target.replaceRoles(new HashSet<>(roles));
        ensureAnActiveAdminRemains();

        log.info("Account roles changed: adminId={} targetId={} before={} after={}",
                callerId, targetId, before, new TreeSet<>(roleNames));
        return AdminUserResponse.from(target);
    }

    private User requireActiveAdmin(UUID callerId) {
        User caller = userRepository.findById(callerId).orElseThrow(AdminPrivilegesRequiredException::new);
        if (!caller.isEnabled() || !caller.hasRole(ADMIN)) {
            throw new AdminPrivilegesRequiredException();
        }
        return caller;
    }

    private void ensureAnActiveAdminRemains() {
        if (userRepository.countActiveAdmins() < 1) {
            throw new IllegalStateException("Invariant violated: no active administrator would remain");
        }
    }
}