package com.nexusgate.management.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "registration_completions")
public class RegistrationCompletion {

    @Id
    @Column(name = "challenge_id", nullable = false, length = 64)
    private String challengeId;

    @Column(name = "organization_id", nullable = false, unique = true)
    private UUID organizationId;

    @Column(name = "otp_hmac", length = 64)
    private String otpHmac;

    @Column(name = "challenge_expires_at")
    private Instant challengeExpiresAt;

    @Column(name = "completed_at", nullable = false, updatable = false)
    private Instant completedAt;

    protected RegistrationCompletion() {
    }

    public RegistrationCompletion(
            String challengeId,
            UUID organizationId,
            String otpHmac,
            Instant challengeExpiresAt
    ) {
        this.challengeId = challengeId;
        this.organizationId = organizationId;
        this.otpHmac = otpHmac;
        this.challengeExpiresAt = challengeExpiresAt;
    }

    @PrePersist
    private void onCreate() {
        if (completedAt == null) {
            completedAt = Instant.now();
        }
    }

    public String getChallengeId() {
        return challengeId;
    }

    public UUID getOrganizationId() {
        return organizationId;
    }

    public String getOtpHmac() {
        return otpHmac;
    }

    public Instant getChallengeExpiresAt() {
        return challengeExpiresAt;
    }

    public Instant getCompletedAt() {
        return completedAt;
    }
}
