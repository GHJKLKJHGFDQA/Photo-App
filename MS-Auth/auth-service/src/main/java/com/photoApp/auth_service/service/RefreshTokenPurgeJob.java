package com.photoApp.auth_service.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class RefreshTokenPurgeJob {

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenPurgeJob.class);

    private final RefreshTokenPurgeService purgeService;

    public RefreshTokenPurgeJob(RefreshTokenPurgeService purgeService) {
        this.purgeService = purgeService;
    }

    @Scheduled(cron = "${app.purge.cron}", zone = "UTC")
    public void run() {
        try {
            int purged = purgeService.purgeExpired();
            if (purged > 0) {
                log.info("Purged {} expired refresh tokens", purged);
            } else {
                log.debug("No expired refresh tokens to purge");
            }
        } catch (RuntimeException e) {
            log.error("Refresh token purge failed", e);
        }
    }
}