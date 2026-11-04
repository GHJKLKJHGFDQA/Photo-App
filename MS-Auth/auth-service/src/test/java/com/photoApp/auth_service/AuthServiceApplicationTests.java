package com.photoApp.auth_service;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.TestPropertySource;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
@TestPropertySource(properties = "DB_PASSWORD=unused-in-tests")
class AuthServiceApplicationTests {

    @Test
    void contextLoads() {
    }
}