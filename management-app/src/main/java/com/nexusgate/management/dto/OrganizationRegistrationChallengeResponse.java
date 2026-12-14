package com.nexusgate.management.dto;

public record OrganizationRegistrationChallengeResponse(
        String message,
        String challengeId,
        long expiresInSeconds
) {
}
