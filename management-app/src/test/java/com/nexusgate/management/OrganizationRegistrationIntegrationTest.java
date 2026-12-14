package com.nexusgate.management;

import com.nexusgate.management.dto.OrganizationRegistrationResponse;
import com.nexusgate.management.dto.OrganizationRegistrationVerificationRequest;
import com.nexusgate.management.model.PendingRegistration;
import com.nexusgate.management.model.RegistrationChallenge;
import com.nexusgate.management.model.RegistrationChallengeLookup;
import com.nexusgate.management.dto.AddUserRequest;
import com.nexusgate.management.dto.UserResponse;
import com.nexusgate.management.exception.ResourceConflictException;
import com.nexusgate.management.model.Organization;
import com.nexusgate.management.model.RegistrationCompletion;
import com.nexusgate.management.model.User;
import com.nexusgate.management.model.UserRole;
import com.nexusgate.management.repository.OrganizationRepository;
import com.nexusgate.management.repository.RegistrationCompletionRepository;
import com.nexusgate.management.repository.UserRepository;
import com.nexusgate.management.service.OrganizationRegistrationService;
import com.nexusgate.management.service.RegistrationChallengeStore;
import com.nexusgate.management.service.RegistrationOtpCryptography;
import com.nexusgate.management.service.RegistrationOtpEmailSender;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import jakarta.validation.Validator;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.reset;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
                "management.jwt.secret=0123456789abcdef0123456789abcdef",
                "management.registration.otp.hmac-secret=0123456789abcdef0123456789abcdef"
})
@AutoConfigureMockMvc
@Testcontainers
class OrganizationRegistrationIntegrationTest {

        @Container
        static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:17");

        @DynamicPropertySource
        static void databaseProperties(DynamicPropertyRegistry registry) {
                registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
                registry.add("spring.datasource.username", POSTGRES::getUsername);
                registry.add("spring.datasource.password", POSTGRES::getPassword);
        }

        @Autowired
        private MockMvc mockMvc;

        @Autowired
        private OrganizationRepository organizationRepository;

        @Autowired
        private OrganizationRegistrationService registrationService;

        @Autowired
        private PasswordEncoder passwordEncoder;

        @Autowired
        private Validator validator;

        @MockitoSpyBean
        private UserRepository userRepository;

        @MockitoSpyBean
        private RegistrationCompletionRepository registrationCompletionRepository;

        @MockitoBean
        private RegistrationChallengeStore registrationChallengeStore;

        @MockitoBean
        private RegistrationOtpEmailSender registrationOtpEmailSender;

        @Autowired
        private RegistrationOtpCryptography registrationOtpCryptography;

        @BeforeEach
        void cleanDatabase() {
                reset(userRepository);
                reset(registrationCompletionRepository);
                reset(registrationChallengeStore);
                reset(registrationOtpEmailSender);
                registrationCompletionRepository.deleteAll();
                userRepository.deleteAll();
                organizationRepository.deleteAll();
        }

        @Test
        void registrationStagesPendingDataAndEmailsOtpWithoutCreatingDatabaseRows() throws Exception {
                when(registrationChallengeStore.create(any(PendingRegistration.class))).thenReturn(true);

                mockMvc.perform(post("/api/v1/organizations/register")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(registrationJson("Acme Systems", "Acme-Team", "Ada Admin", "ADA@example.com")))
                                .andExpect(status().isAccepted())
                                .andExpect(jsonPath("$.message").value("Verification OTP sent"))
                                .andExpect(jsonPath("$.challengeId").isString())
                                .andExpect(jsonPath("$.challengeId")
                                                .value(org.hamcrest.Matchers.matchesPattern("[A-Za-z0-9_-]{43}")))
                                .andExpect(jsonPath("$.expiresInSeconds").value(180))
                                .andExpect(jsonPath("$.otp").doesNotExist())
                                .andExpect(jsonPath("$.adminPassword").doesNotExist())
                                .andExpect(jsonPath("$.adminPasswordHash").doesNotExist())
                                .andExpect(jsonPath("$.organizationName").doesNotExist());

                org.mockito.ArgumentCaptor<PendingRegistration> pendingCaptor = org.mockito.ArgumentCaptor
                                .forClass(PendingRegistration.class);
                verify(registrationChallengeStore).create(pendingCaptor.capture());
                PendingRegistration pending = pendingCaptor.getValue();
                assertEquals("acme-team", pending.organizationSlug());
                assertEquals("ada@example.com", pending.adminEmail());
                assertEquals("Ada Admin", pending.adminName());
                assertNotEquals("A-strong-password-123", pending.adminPasswordHash());
                assertTrue(passwordEncoder.matches("A-strong-password-123", pending.adminPasswordHash()));
                assertEquals(180, pending.expiresAt().getEpochSecond() - pending.createdAt().getEpochSecond());
                verify(registrationOtpEmailSender).sendOrganizationRegistrationOtp(
                                eq("ada@example.com"), org.mockito.ArgumentMatchers.matches("[0-9]{6}"));
                assertEquals(0, organizationRepository.count());
                assertEquals(0, userRepository.count());
        }

        @Test
        void rejectsDuplicateSlugAndDuplicateEmailBeforeStagingChallenge() throws Exception {
                register("first-org", "first@example.com");

                mockMvc.perform(post("/api/v1/organizations/register")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(registrationJson("Second", "FIRST-ORG", "Second Admin", "second@example.com")))
                                .andExpect(status().isConflict());

                mockMvc.perform(post("/api/v1/organizations/register")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(registrationJson("Second", "second-org", "Second Admin", "first@example.com")))
                                .andExpect(status().isConflict());

                assertEquals(1, organizationRepository.count());
                assertEquals(1, userRepository.count());
                verify(registrationChallengeStore, never()).create(any());
                verify(registrationOtpEmailSender, never()).sendOrganizationRegistrationOtp(any(), any());
        }

        @Test
        void rejectsInvalidInput() throws Exception {
                String invalid = """
                                {
                                  "organizationName": "",
                                  "organizationSlug": "not a slug",
                                  "adminName": "",
                                  "adminEmail": "bad-email",
                                  "adminPassword": "short"
                                }
                                """;

                mockMvc.perform(post("/api/v1/organizations/register")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(invalid))
                                .andExpect(status().isBadRequest())
                                .andExpect(jsonPath("$.detail").value("Request validation failed"));

                assertEquals(0, organizationRepository.count());
                verify(registrationChallengeStore, never()).create(any());
        }

        @Test
        void ignoresClientRoleAndOrganizationIdWhenStagingRegistration() throws Exception {
                when(registrationChallengeStore.create(any(PendingRegistration.class))).thenReturn(true);
                UUID arbitraryOrganizationId = UUID.randomUUID();
                String payload = """
                                {
                                  "organizationName": "Trusted Org",
                                  "organizationSlug": "trusted-org",
                                  "adminName": "Initial Admin",
                                  "adminEmail": "initial@example.com",
                                  "adminPassword": "A-strong-password-123",
                                  "role": "MEMBER",
                                  "organizationId": "%s"
                                }
                                """.formatted(arbitraryOrganizationId);

                mockMvc.perform(post("/api/v1/organizations/register")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(payload))
                                .andExpect(status().isAccepted())
                                .andExpect(jsonPath("$.challengeId").exists());

                org.mockito.ArgumentCaptor<PendingRegistration> pendingCaptor = org.mockito.ArgumentCaptor
                                .forClass(PendingRegistration.class);
                verify(registrationChallengeStore).create(pendingCaptor.capture());
                assertEquals("initial@example.com", pendingCaptor.getValue().adminEmail());
                assertEquals(0, organizationRepository.count());
                assertEquals(0, userRepository.count());
                verify(registrationOtpEmailSender).sendOrganizationRegistrationOtp(
                                eq("initial@example.com"), org.mockito.ArgumentMatchers.matches("[0-9]{6}"));
        }

        @Test
        void emailFailureDeletesPendingChallengeAndReturnsServiceUnavailable() throws Exception {
                when(registrationChallengeStore.create(any(PendingRegistration.class))).thenReturn(true);
                doThrow(new org.springframework.mail.MailSendException("mail unavailable"))
                                .when(registrationOtpEmailSender)
                                .sendOrganizationRegistrationOtp(eq("ada@example.com"), any());

                mockMvc.perform(post("/api/v1/organizations/register")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(registrationJson("Acme Systems", "acme-team", "Ada Admin", "ADA@example.com")))
                                .andExpect(status().isServiceUnavailable())
                                .andExpect(jsonPath("$.detail").value(
                                                "Registration verification email is temporarily unavailable"))
                                .andExpect(jsonPath("$.challengeId").doesNotExist());

                org.mockito.ArgumentCaptor<PendingRegistration> pendingCaptor = org.mockito.ArgumentCaptor
                                .forClass(PendingRegistration.class);
                verify(registrationChallengeStore).create(pendingCaptor.capture());
                verify(registrationChallengeStore).deletePendingAfterEmailFailure(
                                pendingCaptor.getValue().challengeId());
                assertEquals(0, organizationRepository.count());
                assertEquals(0, userRepository.count());
        }

        @Test
        void validOtpClaimsChallengeAndCreatesOrganizationAdminAndCompletion() throws Exception {
                String challengeId = "d".repeat(43);
                String otp = "048219";
                RegistrationChallenge challenge = verificationChallenge(challengeId, otp);
                when(registrationChallengeStore.retrieve(challengeId)).thenReturn(
                                new RegistrationChallengeLookup(RegistrationChallengeLookup.Status.READY, challenge));
                when(registrationChallengeStore.claim(eq(challengeId), any())).thenReturn(
                                new RegistrationChallengeStore.ClaimResult("CLAIMED", "PROCESSING"));
                when(registrationChallengeStore.complete(eq(challengeId), any())).thenReturn(true);

                mockMvc.perform(post("/api/v1/organizations/register/verify")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("""
                                                {"challengeId":"%s","otp":"%s"}
                                                """.formatted(challengeId, otp)))
                                .andExpect(status().isOk())
                                .andExpect(jsonPath("$.message").value("Organization registration completed"))
                                .andExpect(jsonPath("$.organizationId").isNotEmpty())
                                .andExpect(jsonPath("$.otp").doesNotExist());

                assertEquals(1, organizationRepository.count());
                assertEquals(1, userRepository.count());
                assertEquals(1, registrationCompletionRepository.count());
                User admin = userRepository.findByEmail("verified-admin@example.com").orElseThrow();
                assertEquals(UserRole.ADMIN, admin.getRole());
                assertEquals("verified-org", organizationRepository
                                .findById(admin.getOrganization().getId()).orElseThrow().getSlug());
                assertTrue(passwordEncoder.matches("A-strong-password-123", admin.getPasswordHash()));
                verify(registrationChallengeStore).claim(eq(challengeId), any());
                verify(registrationChallengeStore).complete(eq(challengeId), any());
        }

        @Test
        void incorrectOtpIncrementsAttemptAndNeverClaimsOrCreatesRecords() throws Exception {
                String challengeId = "e".repeat(43);
                when(registrationChallengeStore.retrieve(challengeId)).thenReturn(
                                new RegistrationChallengeLookup(RegistrationChallengeLookup.Status.READY,
                                                verificationChallenge(challengeId, "048219")));
                when(registrationChallengeStore.recordIncorrectAttempt(challengeId)).thenReturn(
                                new RegistrationChallengeStore.AttemptResult("RECORDED", 1, "PENDING"));

                mockMvc.perform(post("/api/v1/organizations/register/verify")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("""
                                                {"challengeId":"%s","otp":"000000"}
                                                """.formatted(challengeId)))
                                .andExpect(status().isBadRequest())
                                .andExpect(jsonPath("$.detail").value("Invalid verification code"));

                verify(registrationChallengeStore).recordIncorrectAttempt(challengeId);
                verify(registrationChallengeStore, never()).claim(eq(challengeId), any());
                assertEquals(0, organizationRepository.count());
                assertEquals(0, userRepository.count());
        }

        @Test
        void verificationRequiresValidChallengeAndSixDigitOtp() throws Exception {
                mockMvc.perform(post("/api/v1/organizations/register/verify")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("""
                                                {"challengeId":"invalid","otp":"12345"}
                                                """))
                                .andExpect(status().isBadRequest());

                verify(registrationChallengeStore, never()).retrieve(any());
                assertEquals(0, organizationRepository.count());
        }

        @Test
        void completedChallengeRetryReturnsExistingResultWithoutRedisClaim() throws Exception {
                String challengeId = "f".repeat(43);
                OrganizationRegistrationResponse registered = registerOrganization("existing-org",
                                "existing-admin@example.com");
                registrationCompletionRepository.saveAndFlush(new RegistrationCompletion(
                                challengeId,
                                registered.id(),
                                registrationOtpCryptography.completedOtpHmac(challengeId, "123456"),
                                Instant.now().plusSeconds(120)
                ));

                mockMvc.perform(post("/api/v1/organizations/register/verify")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("""
                                                {"challengeId":"%s","otp":"123456"}
                                                """.formatted(challengeId)))
                                .andExpect(status().isOk())
                                .andExpect(jsonPath("$.organizationId").value(registered.id().toString()));

                mockMvc.perform(post("/api/v1/organizations/register/verify")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("""
                                                {"challengeId":"%s","otp":"654321"}
                                                """.formatted(challengeId)))
                                .andExpect(status().isBadRequest());

                verify(registrationChallengeStore, never()).retrieve(challengeId);
                verify(registrationChallengeStore, never()).claim(eq(challengeId), any());
                assertEquals(1, organizationRepository.count());
                assertEquals(1, userRepository.count());
        }

        @Test
        void expiredCompletedChallengeRejectsEvenThePreviouslyCorrectOtp() throws Exception {
                String challengeId = "h".repeat(43);
                OrganizationRegistrationResponse registered = registerOrganization("expired-org",
                                "expired-admin@example.com");
                registrationCompletionRepository.saveAndFlush(new RegistrationCompletion(
                                challengeId,
                                registered.id(),
                                registrationOtpCryptography.completedOtpHmac(challengeId, "123456"),
                                Instant.now().minusSeconds(1)
                ));

                mockMvc.perform(post("/api/v1/organizations/register/verify")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("""
                                                {"challengeId":"%s","otp":"123456"}
                                                """.formatted(challengeId)))
                                .andExpect(status().isBadRequest());

                verify(registrationChallengeStore, never()).retrieve(challengeId);
                assertEquals(1, organizationRepository.count());
                assertEquals(1, userRepository.count());
                assertEquals(1, registrationCompletionRepository.count());
        }

        @Test
        void failedDatabaseTransactionReleasesClaimForRetry() throws Exception {
                String challengeId = "g".repeat(43);
                when(registrationChallengeStore.retrieve(challengeId)).thenReturn(
                                new RegistrationChallengeLookup(RegistrationChallengeLookup.Status.READY,
                                                verificationChallenge(challengeId, "048219")));
                when(registrationChallengeStore.claim(eq(challengeId), any())).thenReturn(
                                new RegistrationChallengeStore.ClaimResult("CLAIMED", "PROCESSING"));
                doThrow(new IllegalStateException("simulated database failure"))
                                .when(registrationCompletionRepository)
                                .saveAndFlush(any(RegistrationCompletion.class));

                org.mockito.ArgumentCaptor<String> tokenCaptor = org.mockito.ArgumentCaptor.forClass(String.class);
                when(registrationChallengeStore.releaseAfterRollback(eq(challengeId), any())).thenReturn(true);

                assertThrows(Exception.class, () -> mockMvc.perform(post("/api/v1/organizations/register/verify")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("""
                                                {"challengeId":"%s","otp":"048219"}
                                                """.formatted(challengeId))));

                verify(registrationChallengeStore).releaseAfterRollback(eq(challengeId), tokenCaptor.capture());
                assertTrue(tokenCaptor.getValue().matches("[A-Za-z0-9_-]{43}"));
                assertEquals(0, organizationRepository.count());
                assertEquals(0, userRepository.count());
        }

        @Test
        void adminCreationServiceAssignsMemberAndHashesPasswordWithinAdminOrganization() {
                OrganizationRegistrationResponse organization = registerOrganization("owner-org", "owner@example.com");

                UserResponse created = registrationService.addUserForAdmin(
                                organization.admin().id(),
                                new AddUserRequest("New Member", "MEMBER@example.com", "A-strong-password-123"));

                assertEquals(UserRole.MEMBER, created.role());
                assertEquals(organization.id(), created.organizationId());
                assertEquals("member@example.com", created.email());
                assertFalse(created.toString().contains("password"));
                User persisted = userRepository.findByEmail("member@example.com").orElseThrow();
                assertNotEquals("A-strong-password-123", persisted.getPasswordHash());
                assertTrue(passwordEncoder.matches("A-strong-password-123", persisted.getPasswordHash()));
        }

        @Test
        void adminCreationServiceRejectsDuplicateEmailAcrossOrganizations() {
                OrganizationRegistrationResponse first = registerOrganization("first-org", "first-admin@example.com");
                registerOrganization("second-org", "second-admin@example.com");

                assertThrows(ResourceConflictException.class, () -> registrationService.addUserForAdmin(
                                first.admin().id(),
                                new AddUserRequest("Duplicate", "SECOND-ADMIN@example.com", "A-strong-password-123")));
                assertEquals(2, userRepository.count());
        }

        @Test
        void addUserRequestValidationRejectsMissingOrMalformedFields() {
                AddUserRequest invalid = new AddUserRequest("", "not-an-email", "short");

                assertFalse(validator.validate(invalid).isEmpty());
        }

        @Test
        void adminCreationServiceRejectsNonAdminCaller() {
                OrganizationRegistrationResponse organization = registerOrganization("non-admin-org",
                                "admin@example.com");
                Organization persistedOrganization = organizationRepository.findById(organization.id()).orElseThrow();
                User member = userRepository.saveAndFlush(new User(
                                persistedOrganization,
                                "Member User",
                                "member@example.com",
                                passwordEncoder.encode("A-strong-password-123"),
                                UserRole.MEMBER));

                assertThrows(AccessDeniedException.class, () -> registrationService.addUserForAdmin(
                                member.getId(),
                                new AddUserRequest("Another Member", "another@example.com", "A-strong-password-123")));
                assertFalse(userRepository.existsByEmail("another@example.com"));
        }

        @Test
        void creationIsScopedToAuthenticatedAdminsPersistedOrganization() {
                OrganizationRegistrationResponse callerOrganization = registerOrganization(
                                "caller-org",
                                "caller-admin@example.com");
                OrganizationRegistrationResponse otherOrganization = registerOrganization(
                                "other-org",
                                "other-admin@example.com");
                AddUserRequest request = new AddUserRequest(
                                "Scoped Member",
                                "scoped@example.com",
                                "A-strong-password-123");

                UserResponse created = registrationService.addUserForAdmin(callerOrganization.admin().id(), request);

                assertEquals(callerOrganization.id(), created.organizationId());
                assertEquals(UserRole.MEMBER, created.role());
                User persisted = userRepository.findByEmail("scoped@example.com").orElseThrow();
                assertEquals(callerOrganization.id(), persisted.getOrganization().getId());
                assertNotEquals(otherOrganization.id(), created.organizationId());
                assertFalse(userRepository.findByEmail("other-admin@example.com").isEmpty());
        }

        private OrganizationRegistrationResponse registerOrganization(String slug, String email) {
                Organization organization = organizationRepository.saveAndFlush(
                                new Organization("Test Organization", slug.toLowerCase(java.util.Locale.ROOT)));
                User admin = userRepository.saveAndFlush(new User(
                                organization,
                                "Organization Admin",
                                email.toLowerCase(java.util.Locale.ROOT),
                                passwordEncoder.encode("A-strong-password-123"),
                                UserRole.ADMIN));
                return new OrganizationRegistrationResponse(
                                organization.getId(),
                                organization.getName(),
                                organization.getSlug(),
                                organization.getStatus(),
                                organization.getCreatedAt(),
                                new OrganizationRegistrationResponse.AdminResponse(
                                                admin.getId(),
                                                admin.getName(),
                                                admin.getEmail(),
                                                admin.getRole(),
                                                admin.getStatus(),
                                                admin.getCreatedAt()));
        }

        private RegistrationChallenge verificationChallenge(String challengeId, String otp) {
                String email = "verified-admin@example.com";
                return new RegistrationChallenge(
                                challengeId,
                                "Verified Organization",
                                "verified-org",
                                "Verified Admin",
                                email,
                                passwordEncoder.encode("A-strong-password-123"),
                                registrationOtpCryptography.otpHmac(
                                                challengeId,
                                                email,
                                                RegistrationOtpCryptography.PURPOSE,
                                                otp),
                                0,
                                java.time.Instant.now(),
                                java.time.Instant.now().plusSeconds(180));
        }

        private void register(String slug, String email) throws Exception {
                registerOrganization(slug, email);
        }

        private String registrationJson(String name, String slug, String adminName, String email) throws Exception {
                return """
                                {
                                  "organizationName": "%s",
                                  "organizationSlug": "%s",
                                  "adminName": "%s",
                                  "adminEmail": "%s",
                                  "adminPassword": "A-strong-password-123"
                                }
                                """.formatted(name, slug, adminName, email);
        }
}
