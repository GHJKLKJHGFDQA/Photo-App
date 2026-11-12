package com.photoApp.auth_service.config;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

@Validated
@ConfigurationProperties(prefix = "app.purge")
public record PurgeProperties(@NotNull Duration retention, @Min(1) int batchSize) { }