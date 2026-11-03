package com.photoApp.auth_service.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "roles")
public class Role {

    @Id
    private Short id;

    @Column(name = "name", nullable = false, unique = true, length = 30)
    private String name;

    protected Role() { }   // constructeur exigé par JPA

    public Short getId() { return id; }
    public String getName() { return name; }
}