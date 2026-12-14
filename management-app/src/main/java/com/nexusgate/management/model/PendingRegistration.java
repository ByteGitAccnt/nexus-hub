package com.nexusgate.management.model;

import java.time.Instant;

public record PendingRegistration(
        String challengeId,
        String organizationName,
        String organizationSlug,
        String adminName,
        String adminEmail,
        String adminPasswordHash,
        String otpHash,
        Instant createdAt,
        Instant expiresAt
) {
}
