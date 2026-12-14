package com.nexusgate.management.dto;

import java.util.UUID;

public record OrganizationRegistrationVerificationResponse(String message, UUID organizationId) {
}
