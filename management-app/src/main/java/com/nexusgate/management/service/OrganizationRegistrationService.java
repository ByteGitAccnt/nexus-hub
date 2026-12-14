package com.nexusgate.management.service;

import com.nexusgate.management.dto.AddUserRequest;
import com.nexusgate.management.dto.OrganizationRegistrationRequest;
import com.nexusgate.management.dto.OrganizationRegistrationResponse;
import com.nexusgate.management.dto.OrganizationRegistrationChallengeResponse;
import com.nexusgate.management.dto.OrganizationRegistrationVerificationRequest;
import com.nexusgate.management.dto.OrganizationRegistrationVerificationResponse;
import com.nexusgate.management.dto.UpdateUserStatusRequest;
import com.nexusgate.management.dto.UserResponse;
import com.nexusgate.management.exception.ResourceConflictException;
import com.nexusgate.management.exception.ResourceNotFoundException;
import com.nexusgate.management.exception.RegistrationDeliveryException;
import com.nexusgate.management.exception.InvalidRequestException;
import com.nexusgate.management.model.Organization;
import com.nexusgate.management.model.OrganizationStatus;
import com.nexusgate.management.model.PendingRegistration;
import com.nexusgate.management.model.RegistrationChallenge;
import com.nexusgate.management.model.RegistrationChallengeLookup;
import com.nexusgate.management.model.RegistrationCompletion;
import com.nexusgate.management.model.User;
import com.nexusgate.management.model.UserRole;
import com.nexusgate.management.model.UserStatus;
import com.nexusgate.management.repository.OrganizationRepository;
import com.nexusgate.management.repository.RegistrationCompletionRepository;
import com.nexusgate.management.repository.UserRepository;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.mail.MailException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Locale;
import java.util.List;
import java.util.UUID;
import java.time.Instant;

@Service
public class OrganizationRegistrationService {

    private static final Logger LOGGER = LoggerFactory.getLogger(OrganizationRegistrationService.class);

    private final OrganizationRepository organizationRepository;
    private final RegistrationCompletionRepository registrationCompletionRepository;
    private final RegistrationChallengeStore registrationChallengeStore;
    private final RegistrationOtpCryptography registrationOtpCryptography;
    private final RegistrationOtpEmailSender registrationOtpEmailSender;
    private final TransactionTemplate transactionTemplate;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public OrganizationRegistrationService(
            OrganizationRepository organizationRepository,
            RegistrationCompletionRepository registrationCompletionRepository,
            RegistrationChallengeStore registrationChallengeStore,
            RegistrationOtpCryptography registrationOtpCryptography,
            RegistrationOtpEmailSender registrationOtpEmailSender,
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            PlatformTransactionManager transactionManager
    ) {
        this.organizationRepository = organizationRepository;
        this.registrationCompletionRepository = registrationCompletionRepository;
        this.registrationChallengeStore = registrationChallengeStore;
        this.registrationOtpCryptography = registrationOtpCryptography;
        this.registrationOtpEmailSender = registrationOtpEmailSender;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    public OrganizationRegistrationChallengeResponse stageRegistration(OrganizationRegistrationRequest request) {
        String slug = normalize(request.organizationSlug());
        String email = normalize(request.adminEmail());
        if (organizationRepository.existsBySlug(slug)) {
            throw new ResourceConflictException("Organization slug is already registered");
        }
        if (userRepository.existsByEmail(email)) {
            throw new ResourceConflictException("Email is already registered");
        }

        Instant createdAt = Instant.now();
        Instant expiresAt = createdAt.plus(RegistrationChallengeStore.CHALLENGE_TTL);
        String challengeId = registrationOtpCryptography.newChallengeId();
        String otp = registrationOtpCryptography.newOtp();
        String otpHash = registrationOtpCryptography.otpHmac(
                challengeId, email, RegistrationOtpCryptography.PURPOSE, otp);
        PendingRegistration pendingRegistration = new PendingRegistration(
                challengeId,
                request.organizationName().trim(),
                slug,
                request.adminName().trim(),
                email,
                passwordEncoder.encode(request.adminPassword()),
                otpHash,
                createdAt,
                expiresAt
        );

        if (!registrationChallengeStore.create(pendingRegistration)) {
            throw new RegistrationDeliveryException("Could not start organization registration verification",
                    new IllegalStateException("Registration challenge ID collision"));
        }
        try {
            registrationOtpEmailSender.sendOrganizationRegistrationOtp(email, otp);
        } catch (MailException exception) {
            try {
                registrationChallengeStore.deletePendingAfterEmailFailure(challengeId);
            } catch (RuntimeException cleanupException) {
                exception.addSuppressed(cleanupException);
            }
            throw new RegistrationDeliveryException("Could not send organization registration verification email",
                    exception);
        }

        return new OrganizationRegistrationChallengeResponse(
                "Verification OTP sent",
                challengeId,
                RegistrationChallengeStore.CHALLENGE_TTL.toSeconds()
        );
    }

    public OrganizationRegistrationVerificationResponse verifyRegistration(
            OrganizationRegistrationVerificationRequest request
    ) {
        RegistrationCompletion completed = registrationCompletionRepository.findById(request.challengeId())
                .orElse(null);
        if (completed != null) {
            return completedResponseOrReject(request.challengeId(), request.otp(), completed);
        }

        RegistrationChallengeLookup lookup = registrationChallengeStore.retrieve(request.challengeId());
        if (lookup.status() != RegistrationChallengeLookup.Status.READY) {
            return completedResponseOrReject(request.challengeId(), request.otp(), lookup.status());
        }

        RegistrationChallenge challenge = lookup.challenge();
        String submittedHmac = registrationOtpCryptography.otpHmac(
                challenge.challengeId(),
                challenge.adminEmail(),
                RegistrationOtpCryptography.PURPOSE,
                request.otp()
        );
        if (!registrationOtpCryptography.matches(challenge.otpHash(), submittedHmac)) {
            RegistrationChallengeStore.AttemptResult attempt =
                    registrationChallengeStore.recordIncorrectAttempt(request.challengeId());
            if (!"RECORDED".equals(attempt.status())) {
                return completedResponseOrReject(
                        request.challengeId(),
                        request.otp(),
                        RegistrationChallengeLookup.Status.NOT_PENDING
                );
            }
            throw new InvalidRequestException("Invalid verification code");
        }

        String processingToken = registrationOtpCryptography.newProcessingToken();
        RegistrationChallengeStore.ClaimResult claim =
                registrationChallengeStore.claim(request.challengeId(), processingToken);
        if (!"CLAIMED".equals(claim.status())) {
            return completedResponseOrReject(
                    request.challengeId(),
                    request.otp(),
                    RegistrationChallengeLookup.Status.NOT_PENDING
            );
        }

        OrganizationRegistrationResponse registration;
        try {
            registration = transactionTemplate.execute(status -> persistVerifiedRegistration(
                    request.challengeId(),
                    challenge.organizationName(),
                    challenge.organizationSlug(),
                    challenge.adminName(),
                    challenge.adminEmail(),
                    challenge.adminPasswordHash(),
                    registrationOtpCryptography.completedOtpHmac(request.challengeId(), request.otp()),
                    challenge.expiresAt()
            ));
        } catch (RuntimeException registrationFailure) {
            RegistrationCompletion recovered = registrationCompletionRepository.findById(request.challengeId())
                    .orElse(null);
            if (recovered != null) {
                completeChallengeAfterCommit(request.challengeId(), processingToken);
                return completedResponseOrReject(request.challengeId(), request.otp(), recovered);
            }
            try {
                registrationChallengeStore.releaseAfterRollback(request.challengeId(), processingToken);
            } catch (RuntimeException releaseFailure) {
                registrationFailure.addSuppressed(releaseFailure);
            }
            throw registrationFailure;
        }

        if (registration == null) {
            throw new IllegalStateException("Organization registration transaction returned no result");
        }
        completeChallengeAfterCommit(request.challengeId(), processingToken);
        return new OrganizationRegistrationVerificationResponse(
                "Organization registration completed",
                registration.id()
        );
    }

    private OrganizationRegistrationVerificationResponse completedResponseOrReject(
            String challengeId,
            String otp,
            RegistrationChallengeLookup.Status status
    ) {
        RegistrationCompletion completed = registrationCompletionRepository.findById(challengeId).orElse(null);
        if (completed != null) {
            return completedResponseOrReject(challengeId, otp, completed);
        }
        if (status == RegistrationChallengeLookup.Status.NOT_PENDING) {
            throw new ResourceConflictException("Registration verification is already being processed");
        }
        throw new InvalidRequestException("Registration challenge is invalid, expired, or locked");
    }

    private OrganizationRegistrationVerificationResponse completedResponseOrReject(
            String challengeId,
            String otp,
            RegistrationCompletion completion
    ) {
        Instant expiresAt = completion.getChallengeExpiresAt();
        if (expiresAt == null || !Instant.now().isBefore(expiresAt)) {
            throw new InvalidRequestException("Registration challenge is invalid, expired, or locked");
        }
        String submittedHmac = registrationOtpCryptography.completedOtpHmac(challengeId, otp);
        if (!registrationOtpCryptography.matches(completion.getOtpHmac(), submittedHmac)) {
            throw new InvalidRequestException("Registration challenge is invalid, expired, or locked");
        }
        return completedResponse(completion);
    }

    private OrganizationRegistrationVerificationResponse completedResponse(RegistrationCompletion completion) {
        return new OrganizationRegistrationVerificationResponse(
                "Organization registration completed",
                completion.getOrganizationId()
        );
    }

    private void completeChallengeAfterCommit(String challengeId, String processingToken) {
        try {
            registrationChallengeStore.complete(challengeId, processingToken);
        } catch (RuntimeException cleanupFailure) {
            LOGGER.warn("Registration committed, but Redis challenge cleanup failed", cleanupFailure);
        }
    }

    private OrganizationRegistrationResponse persistVerifiedRegistration(
            String challengeId,
            String organizationName,
            String organizationSlug,
            String adminName,
            String adminEmail,
            String adminPasswordHash,
            String otpHmac,
            Instant challengeExpiresAt
    ) {
        if (registrationCompletionRepository.existsById(challengeId)) {
            throw new ResourceConflictException("Registration challenge has already been completed");
        }

        String slug = normalize(organizationSlug);
        String email = normalize(adminEmail);
        if (organizationRepository.existsBySlug(slug)) {
            throw new ResourceConflictException("Organization slug is already registered");
        }
        if (userRepository.existsByEmail(email)) {
            throw new ResourceConflictException("Email is already registered");
        }

        try {
            Organization organization = organizationRepository.saveAndFlush(
                    new Organization(organizationName.trim(), slug)
            );
            User admin = userRepository.saveAndFlush(new User(
                    organization,
                    adminName.trim(),
                    email,
                    adminPasswordHash,
                    UserRole.ADMIN
            ));
            registrationCompletionRepository.saveAndFlush(
                    new RegistrationCompletion(challengeId, organization.getId(), otpHmac, challengeExpiresAt)
            );
            return toResponse(organization, admin);
        } catch (DataIntegrityViolationException exception) {
            throw new ResourceConflictException("Organization slug, email, or registration challenge is already registered");
        }
    }

    @Transactional
    public UserResponse addUserForAdmin(UUID actorUserId, AddUserRequest request) {
        User actor = userRepository.findById(actorUserId)
                .orElseThrow(() -> new AccessDeniedException("Active organization administrator required"));
        Organization organization = actor.getOrganization();
        if (actor.getRole() != UserRole.ADMIN
                || actor.getStatus() != UserStatus.ACTIVE
                || organization.getStatus() != OrganizationStatus.ACTIVE) {
            throw new AccessDeniedException("Active organization administrator required");
        }

        String email = normalize(request.email());
        if (userRepository.existsByEmail(email)) {
            throw new ResourceConflictException("Email is already registered");
        }
        try {
            User created = userRepository.saveAndFlush(new User(
                    organization,
                    request.name().trim(),
                    email,
                    passwordEncoder.encode(request.password()),
                    UserRole.MEMBER
            ));
            return new UserResponse(
                    created.getId(),
                    organization.getId(),
                    created.getName(),
                    created.getEmail(),
                    created.getRole(),
                    created.getStatus(),
                    created.getCreatedAt()
            );
        } catch (DataIntegrityViolationException exception) {
            throw new ResourceConflictException("Email is already registered");
        }
    }

    @Transactional(readOnly = true)
    public List<UserResponse> listUsersForAdmin(UUID actorUserId) {
        User actor = userRepository.findById(actorUserId)
                .orElseThrow(() -> new AccessDeniedException("Active organization administrator required"));
        Organization organization = actor.getOrganization();
        if (actor.getRole() != UserRole.ADMIN
                || actor.getStatus() != UserStatus.ACTIVE
                || organization.getStatus() != OrganizationStatus.ACTIVE) {
            throw new AccessDeniedException("Active organization administrator required");
        }

        return userRepository.findAllByOrganization_IdOrderByCreatedAtAsc(organization.getId())
                .stream()
                .map(user -> new UserResponse(
                        user.getId(),
                        organization.getId(),
                        user.getName(),
                        user.getEmail(),
                        user.getRole(),
                        user.getStatus(),
                        user.getCreatedAt()))
                .toList();
    }

    @Transactional
    public UserResponse setMemberStatusForAdmin(
            UUID actorUserId,
            UUID targetUserId,
            UpdateUserStatusRequest request
    ) {
        User actor = userRepository.findById(actorUserId)
                .orElseThrow(() -> new AccessDeniedException("Active organization administrator required"));
        Organization organization = actor.getOrganization();
        if (actor.getRole() != UserRole.ADMIN
                || actor.getStatus() != UserStatus.ACTIVE
                || organization.getStatus() != OrganizationStatus.ACTIVE) {
            throw new AccessDeniedException("Active organization administrator required");
        }

        User target = userRepository.findById(targetUserId)
                .filter(user -> user.getOrganization().getId().equals(organization.getId()))
                .filter(user -> user.getRole() == UserRole.MEMBER)
                .orElseThrow(() -> new ResourceNotFoundException("Member not found"));

        target.setStatus(request.active() ? UserStatus.ACTIVE : UserStatus.DISABLED);
        User updated = userRepository.saveAndFlush(target);
        return new UserResponse(
                updated.getId(),
                organization.getId(),
                updated.getName(),
                updated.getEmail(),
                updated.getRole(),
                updated.getStatus(),
                updated.getCreatedAt()
        );
    }

    private static String normalize(String value) {
        return value.trim().toLowerCase(Locale.ROOT);
    }

    private static OrganizationRegistrationResponse toResponse(Organization organization, User admin) {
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
                        admin.getCreatedAt()
                )
        );
    }
}
