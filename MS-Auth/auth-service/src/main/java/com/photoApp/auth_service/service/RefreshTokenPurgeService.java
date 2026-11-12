package com.photoApp.auth_service.service;

import com.photoApp.auth_service.config.PurgeProperties;
import com.photoApp.auth_service.repository.RefreshTokenRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
public class RefreshTokenPurgeService {

    private final RefreshTokenRepository repository;
    private final PurgeProperties properties;
    private final Clock clock;

    public RefreshTokenPurgeService(RefreshTokenRepository repository, PurgeProperties properties, Clock clock) {
        this.repository = repository;
        this.properties = properties;
        this.clock = clock;
    }

    /** Pas de @Transactional ici : chaque lot est validé séparément par le repository. */
    public int purgeExpired() {
        Instant threshold = clock.instant().minus(properties.retention());
        int total = 0;
        List<UUID> ids;
        do {
            ids = repository.findExpiredIds(threshold, PageRequest.of(0, properties.batchSize()));
            if (!ids.isEmpty()) {
                repository.deleteAllByIdInBatch(ids);
                total += ids.size();
            }
        } while (ids.size() == properties.batchSize());
        return total;
    }
}