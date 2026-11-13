package com.photoApp.auth_service.service;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Component
public class AdminLock {

    public static final long KEY = 7_302_026_001L;

    private final JdbcTemplate jdbc;

    public AdminLock(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void acquire() {
        jdbc.queryForObject("SELECT 1 FROM (SELECT pg_advisory_xact_lock(?)) AS lock", Integer.class, KEY);
    }
}