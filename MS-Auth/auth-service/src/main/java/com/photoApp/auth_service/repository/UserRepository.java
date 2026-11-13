package com.photoApp.auth_service.repository;

import com.photoApp.auth_service.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<User, UUID> {

    Optional<User> findByEmail(String email);

    boolean existsByEmail(String email); 
    
    @Query("SELECT count(DISTINCT u) FROM User u JOIN u.roles r WHERE r.name = 'ADMIN' AND u.enabled = true")
    long countActiveAdmins();
}