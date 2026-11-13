package com.photoApp.auth_service.repository;

import com.photoApp.auth_service.entity.Role;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface RoleRepository extends JpaRepository<Role, Short> {

    Optional<Role> findByName(String name);
    List<Role> findByNameIn(Collection<String> names);
}