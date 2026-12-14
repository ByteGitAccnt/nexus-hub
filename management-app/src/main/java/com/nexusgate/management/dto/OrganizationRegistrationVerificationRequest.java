package com.nexusgate.management.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record OrganizationRegistrationVerificationRequest(
        @NotBlank
        @Pattern(regexp = "^[A-Za-z0-9_-]{43}$")
        String challengeId,

        @NotBlank
        @Pattern(regexp = "^[0-9]{6}$")
        String otp
) {
}
