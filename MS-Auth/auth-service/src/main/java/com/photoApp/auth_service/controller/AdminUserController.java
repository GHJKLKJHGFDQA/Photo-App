package com.photoApp.auth_service.controller;

import com.photoApp.auth_service.dto.AdminUserResponse;
import com.photoApp.auth_service.dto.PageResponse;
import com.photoApp.auth_service.dto.UpdateRolesRequest;
import com.photoApp.auth_service.dto.UpdateStatusRequest;
import com.photoApp.auth_service.dto.UserListQuery;
import com.photoApp.auth_service.service.AdminUserService;
import com.photoApp.auth_service.service.UserService;
import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/admin/users")
public class AdminUserController {

    private static final Logger log = LoggerFactory.getLogger(AdminUserController.class);

    private final UserService userService;
    private final AdminUserService adminUserService;

    public AdminUserController(UserService userService, AdminUserService adminUserService) {
        this.userService = userService;
        this.adminUserService = adminUserService;
    }

    @GetMapping
    public PageResponse<AdminUserResponse> list(@Valid UserListQuery query, @AuthenticationPrincipal Jwt jwt) {
        log.info("Admin listed users: adminId={} page={} size={} sort={},{}",
                jwt.getSubject(), query.page(), query.size(), query.sortBy(), query.direction());
        return userService.listUsers(query);
    }

    @PatchMapping("/{id}/status")
    public AdminUserResponse updateStatus(@PathVariable("id") UUID id,
                                          @Valid @RequestBody UpdateStatusRequest request,
                                          @AuthenticationPrincipal Jwt jwt) {
        return adminUserService.setEnabled(UUID.fromString(jwt.getSubject()), id, request.enabled());
    }

    @PutMapping("/{id}/roles")
    public AdminUserResponse updateRoles(@PathVariable("id") UUID id,
                                         @Valid @RequestBody UpdateRolesRequest request,
                                         @AuthenticationPrincipal Jwt jwt) {
        return adminUserService.setRoles(UUID.fromString(jwt.getSubject()), id, request.roles());
    }
}