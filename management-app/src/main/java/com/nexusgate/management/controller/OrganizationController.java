package com.nexusgate.management.controller;

import com.nexusgate.management.dto.OrganizationRegistrationRequest;
import com.nexusgate.management.dto.OrganizationRegistrationChallengeResponse;
import com.nexusgate.management.dto.OrganizationRegistrationVerificationRequest;
import com.nexusgate.management.dto.OrganizationRegistrationVerificationResponse;
import com.nexusgate.management.service.OrganizationRegistrationService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.ExampleObject;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/organizations")
@Tag(name = "Organization", description = "Organization registration")
public class OrganizationController {

    private final OrganizationRegistrationService registrationService;

    public OrganizationController(OrganizationRegistrationService registrationService) {
        this.registrationService = registrationService;
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @Operation(
            summary = "Register an organization",
            description = "Starts organization registration and emails an OTP to the initial administrator. Public endpoint.",
            requestBody = @io.swagger.v3.oas.annotations.parameters.RequestBody(content = @Content(
                    examples = @ExampleObject(name = "Registration", value = """
                            {
                              "organizationName": "Acme Systems",
                              "organizationSlug": "acme-systems",
                              "adminName": "Ada Admin",
                              "adminEmail": "ada@example.com",
                              "adminPassword": "<strong-password>"
                            }
                            """))))
    @ApiResponse(responseCode = "202", description = "Verification OTP sent",
            content = @Content(schema = @Schema(implementation = OrganizationRegistrationChallengeResponse.class),
                    examples = @ExampleObject(value = """
                            {
                              "message": "Verification OTP sent",
                              "challengeId": "<random-challenge-id>",
                              "expiresInSeconds": 180
                            }
                            """)))
    public OrganizationRegistrationChallengeResponse register(
            @Valid @RequestBody OrganizationRegistrationRequest request
    ) {
        return registrationService.stageRegistration(request);
    }

    @PostMapping("/register/verify")
    @ResponseStatus(HttpStatus.OK)
    @Operation(
            summary = "Verify organization registration email",
            description = "Verifies the emailed OTP and creates the organization and initial administrator. Public endpoint.",
            requestBody = @io.swagger.v3.oas.annotations.parameters.RequestBody(content = @Content(
                    examples = @ExampleObject(name = "Verification", value = """
                            {
                              "challengeId": "<challenge-id>",
                              "otp": "048219"
                            }
                            """)))
    )
    @ApiResponse(responseCode = "200", description = "Organization registration completed",
            content = @Content(schema = @Schema(
                    implementation = OrganizationRegistrationVerificationResponse.class)))
    public OrganizationRegistrationVerificationResponse verifyRegistration(
            @Valid @RequestBody OrganizationRegistrationVerificationRequest request
    ) {
        return registrationService.verifyRegistration(request);
    }
}
