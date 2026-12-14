package com.nexusgate.management.model;

import java.time.Instant;

public record RegistrationChallenge(
        String challengeId,
        String organizationName,
        String organizationSlug,
        String adminName,
        String adminEmail,
        String adminPasswordHash,
        String otpHash,
        int attemptCount,
        Instant createdAt,
        Instant expiresAt
) {
}
