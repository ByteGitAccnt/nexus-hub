package com.nexusgate.management.service;

import com.nexusgate.management.model.PendingRegistration;
import com.nexusgate.management.model.RegistrationChallenge;
import com.nexusgate.management.model.RegistrationChallengeLookup;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Repository;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

@Repository
public class RegistrationChallengeStore {

    public static final Duration CHALLENGE_TTL = Duration.ofSeconds(180);
    public static final int MAX_INCORRECT_ATTEMPTS = 3;
    private static final String KEY_PREFIX = "registration:challenge:";
    private static final Pattern CHALLENGE_ID_PATTERN = Pattern.compile("[A-Za-z0-9_-]{43}");
    private static final DefaultRedisScript<Long> CREATE_SCRIPT = script("redis/registration-create.lua", Long.class);
    private static final DefaultRedisScript<List> RETRIEVE_SCRIPT = script("redis/registration-retrieve.lua", List.class);
    private static final DefaultRedisScript<List> INCORRECT_SCRIPT = script("redis/registration-incorrect.lua", List.class);
    private static final DefaultRedisScript<List> CLAIM_SCRIPT = script("redis/registration-claim.lua", List.class);
    private static final DefaultRedisScript<Long> COMPLETE_SCRIPT = script("redis/registration-complete.lua", Long.class);
    private static final DefaultRedisScript<Long> RELEASE_SCRIPT = script("redis/registration-release.lua", Long.class);
    private static final DefaultRedisScript<Long> DELETE_PENDING_SCRIPT = script("redis/registration-delete-pending.lua", Long.class);

    private final StringRedisTemplate redisTemplate;

    public RegistrationChallengeStore(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    public boolean create(PendingRegistration registration) {
        validateChallengeId(registration.challengeId());
        Map<String, String> fields = Map.ofEntries(
                Map.entry("challengeId", registration.challengeId()),
                Map.entry("purpose", RegistrationOtpCryptography.PURPOSE),
                Map.entry("status", "PENDING"),
                Map.entry("organizationName", registration.organizationName()),
                Map.entry("organizationSlug", registration.organizationSlug()),
                Map.entry("adminName", registration.adminName()),
                Map.entry("adminEmail", registration.adminEmail()),
                Map.entry("adminPasswordHash", registration.adminPasswordHash()),
                Map.entry("otpHash", registration.otpHash()),
                Map.entry("attemptCount", "0"),
                Map.entry("createdAt", registration.createdAt().toString()),
                Map.entry("expiresAt", registration.expiresAt().toString())
        );
        List<String> args = new ArrayList<>();
        args.add(Long.toString(CHALLENGE_TTL.toSeconds()));
        fields.forEach((field, value) -> {
            args.add(field);
            args.add(value);
        });
        Long created = redisTemplate.execute(CREATE_SCRIPT, List.of(key(registration.challengeId())),
                args.toArray());
        return Long.valueOf(1).equals(created);
    }

    public RegistrationChallengeLookup retrieve(String challengeId) {
        validateChallengeId(challengeId);
        List<?> result = redisTemplate.execute(RETRIEVE_SCRIPT, List.of(key(challengeId)),
                RegistrationOtpCryptography.PURPOSE, Integer.toString(MAX_INCORRECT_ATTEMPTS));
        if (result == null || result.isEmpty()) {
            return new RegistrationChallengeLookup(RegistrationChallengeLookup.Status.MISSING, null);
        }

        String status = string(result.get(0));
        RegistrationChallengeLookup.Status lookupStatus = switch (status) {
            case "READY" -> RegistrationChallengeLookup.Status.READY;
            case "MISSING" -> RegistrationChallengeLookup.Status.MISSING;
            case "EXPIRED" -> RegistrationChallengeLookup.Status.EXPIRED;
            case "WRONG_PURPOSE" -> RegistrationChallengeLookup.Status.WRONG_PURPOSE;
            case "NOT_PENDING" -> RegistrationChallengeLookup.Status.NOT_PENDING;
            case "LOCKED" -> RegistrationChallengeLookup.Status.LOCKED;
            default -> throw new IllegalStateException("Unexpected registration challenge state");
        };
        if (lookupStatus != RegistrationChallengeLookup.Status.READY) {
            return new RegistrationChallengeLookup(lookupStatus, null);
        }
        RegistrationChallenge challenge = new RegistrationChallenge(
                string(result.get(1)),
                string(result.get(2)),
                string(result.get(3)),
                string(result.get(4)),
                string(result.get(5)),
                string(result.get(6)),
                string(result.get(7)),
                Integer.parseInt(string(result.get(8))),
                Instant.parse(string(result.get(9))),
                Instant.parse(string(result.get(10)))
        );
        return new RegistrationChallengeLookup(lookupStatus, challenge);
    }

    public AttemptResult recordIncorrectAttempt(String challengeId) {
        validateChallengeId(challengeId);
        List<?> result = redisTemplate.execute(INCORRECT_SCRIPT, List.of(key(challengeId)),
                RegistrationOtpCryptography.PURPOSE, Integer.toString(MAX_INCORRECT_ATTEMPTS));
        if (result == null || result.size() < 3) {
            throw new IllegalStateException("Redis returned an invalid incorrect-attempt result");
        }
        return new AttemptResult(string(result.get(0)), Integer.parseInt(string(result.get(1))),
                string(result.get(2)));
    }

    public ClaimResult claim(String challengeId, String processingToken) {
        validateChallengeId(challengeId);
        if (processingToken == null || processingToken.isBlank()) {
            throw new IllegalArgumentException("Processing token must not be blank");
        }
        List<?> result = redisTemplate.execute(CLAIM_SCRIPT, List.of(key(challengeId)),
                RegistrationOtpCryptography.PURPOSE, Integer.toString(MAX_INCORRECT_ATTEMPTS), processingToken);
        if (result == null || result.size() < 2) {
            throw new IllegalStateException("Redis returned an invalid claim result");
        }
        return new ClaimResult(string(result.get(0)), string(result.get(1)));
    }

    public boolean complete(String challengeId, String processingToken) {
        validateChallengeId(challengeId);
        return Long.valueOf(1).equals(redisTemplate.execute(COMPLETE_SCRIPT,
                List.of(key(challengeId)), processingToken));
    }

    public boolean releaseAfterRollback(String challengeId, String processingToken) {
        validateChallengeId(challengeId);
        return Long.valueOf(1).equals(redisTemplate.execute(RELEASE_SCRIPT,
                List.of(key(challengeId)), processingToken));
    }

    public boolean deletePendingAfterEmailFailure(String challengeId) {
        validateChallengeId(challengeId);
        return Long.valueOf(1).equals(redisTemplate.execute(DELETE_PENDING_SCRIPT,
                List.of(key(challengeId)), challengeId, RegistrationOtpCryptography.PURPOSE));
    }

    public static String redisKey(String challengeId) {
        validateChallengeId(challengeId);
        return key(challengeId);
    }

    private static String key(String challengeId) {
        return KEY_PREFIX + challengeId;
    }

    private static void validateChallengeId(String challengeId) {
        if (challengeId == null || !CHALLENGE_ID_PATTERN.matcher(challengeId).matches()) {
            throw new IllegalArgumentException("Invalid registration challenge ID");
        }
    }

    private static String string(Object value) {
        return value instanceof byte[] bytes ? new String(bytes, java.nio.charset.StandardCharsets.UTF_8)
                : value.toString();
    }

    private static <T> DefaultRedisScript<T> script(String path, Class<T> resultType) {
        DefaultRedisScript<T> script = new DefaultRedisScript<>();
        script.setLocation(new ClassPathResource(path));
        script.setResultType(resultType);
        return script;
    }

    public record AttemptResult(String status, int attemptCount, String challengeState) {
    }

    public record ClaimResult(String status, String challengeState) {
    }
}
