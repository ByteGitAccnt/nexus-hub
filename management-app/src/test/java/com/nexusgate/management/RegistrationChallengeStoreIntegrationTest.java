package com.nexusgate.management;

import com.nexusgate.management.model.PendingRegistration;
import com.nexusgate.management.model.RegistrationChallengeLookup;
import com.nexusgate.management.service.RegistrationChallengeStore;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.DockerImageName;

import java.time.Instant;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.ArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RegistrationChallengeStoreIntegrationTest {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final GenericContainer<?> REDIS = new GenericContainer<>(DockerImageName.parse("redis:7-alpine"))
            .withExposedPorts(6379);
    private static LettuceConnectionFactory connectionFactory;
    private static StringRedisTemplate redisTemplate;
    private static RegistrationChallengeStore store;

    @BeforeAll
    static void startRedis() {
        REDIS.start();
        RedisStandaloneConfiguration configuration = new RedisStandaloneConfiguration(
                REDIS.getHost(), REDIS.getMappedPort(6379));
        connectionFactory = new LettuceConnectionFactory(configuration);
        connectionFactory.afterPropertiesSet();
        redisTemplate = new StringRedisTemplate(connectionFactory);
        redisTemplate.afterPropertiesSet();
        store = new RegistrationChallengeStore(redisTemplate);
    }

    @AfterAll
    static void stopRedis() {
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
        REDIS.stop();
    }

    @Test
    void createsExpiringChallengeAndRetrievesWithoutIncrementingAttempts() {
        PendingRegistration pending = pending();

        assertTrue(store.create(pending));
        String redisKey = RegistrationChallengeStore.redisKey(pending.challengeId());
        Long ttl = redisTemplate.getExpire(redisKey, TimeUnit.SECONDS);
        assertNotNull(ttl);
        assertTrue(ttl > 0 && ttl <= RegistrationChallengeStore.CHALLENGE_TTL.toSeconds());

        RegistrationChallengeLookup lookup = store.retrieve(pending.challengeId());
        assertEquals(RegistrationChallengeLookup.Status.READY, lookup.status());
        assertEquals(pending.challengeId(), lookup.challenge().challengeId());
        assertEquals("admin@example.com", lookup.challenge().adminEmail());
        assertEquals("$2a$encoded", lookup.challenge().adminPasswordHash());
        assertEquals(0, lookup.challenge().attemptCount());
        assertEquals(0, store.retrieve(pending.challengeId()).challenge().attemptCount());
    }

    @Test
    void recordsOnlyThreeWrongAttemptsAndLocksChallengeAtomically() {
        PendingRegistration pending = pending();
        store.create(pending);

        assertEquals(1, store.recordIncorrectAttempt(pending.challengeId()).attemptCount());
        assertEquals(2, store.recordIncorrectAttempt(pending.challengeId()).attemptCount());
        RegistrationChallengeStore.AttemptResult locked = store.recordIncorrectAttempt(pending.challengeId());
        assertEquals(3, locked.attemptCount());
        assertEquals("LOCKED", locked.challengeState());

        RegistrationChallengeStore.AttemptResult rejected = store.recordIncorrectAttempt(pending.challengeId());
        assertEquals("NOT_PENDING", rejected.status());
        assertEquals(3, rejected.attemptCount());
        assertEquals(RegistrationChallengeLookup.Status.LOCKED,
                store.retrieve(pending.challengeId()).status());
    }

    @Test
    void onlyOneValidClaimCanFinalizeAndOnlyItsOwnerCanRelease() {
        PendingRegistration pending = pending();
        store.create(pending);
        String processingToken = "server-generated-processing-token";

        assertEquals("CLAIMED", store.claim(pending.challengeId(), processingToken).status());
        assertEquals("NOT_PENDING", store.claim(pending.challengeId(), "second-token").status());
        assertFalse(store.complete(pending.challengeId(), "wrong-owner"));
        assertFalse(store.releaseAfterRollback(pending.challengeId(), "wrong-owner"));
        assertTrue(store.releaseAfterRollback(pending.challengeId(), processingToken));
        assertEquals(RegistrationChallengeLookup.Status.READY, store.retrieve(pending.challengeId()).status());

        assertEquals("CLAIMED", store.claim(pending.challengeId(), "new-owner").status());
        assertTrue(store.complete(pending.challengeId(), "new-owner"));
        assertEquals(RegistrationChallengeLookup.Status.MISSING, store.retrieve(pending.challengeId()).status());
    }

    @Test
    void concurrentClaimsAllowOnlyOneProcessingOwner() throws Exception {
        PendingRegistration pending = pending();
        store.create(pending);
        ExecutorService executor = Executors.newFixedThreadPool(2);
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        try {
            Future<RegistrationChallengeStore.ClaimResult> first = executor.submit(() -> {
                ready.countDown();
                start.await();
                return store.claim(pending.challengeId(), "first-processing-token");
            });
            Future<RegistrationChallengeStore.ClaimResult> second = executor.submit(() -> {
                ready.countDown();
                start.await();
                return store.claim(pending.challengeId(), "second-processing-token");
            });

            assertTrue(ready.await(5, TimeUnit.SECONDS));
            start.countDown();
            AtomicInteger claimedCount = new AtomicInteger();
            if ("CLAIMED".equals(first.get(5, TimeUnit.SECONDS).status())) {
                claimedCount.incrementAndGet();
            }
            if ("CLAIMED".equals(second.get(5, TimeUnit.SECONDS).status())) {
                claimedCount.incrementAndGet();
            }
            assertEquals(1, claimedCount.get());
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void concurrentIncorrectAttemptsCannotExceedLimit() throws Exception {
        PendingRegistration pending = pending();
        store.create(pending);
        ExecutorService executor = Executors.newFixedThreadPool(8);
        CountDownLatch ready = new CountDownLatch(8);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<RegistrationChallengeStore.AttemptResult>> attempts = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                attempts.add(executor.submit(() -> {
                    ready.countDown();
                    start.await();
                    return store.recordIncorrectAttempt(pending.challengeId());
                }));
            }
            assertTrue(ready.await(5, TimeUnit.SECONDS));
            start.countDown();

            int recordedAttempts = 0;
            for (Future<RegistrationChallengeStore.AttemptResult> attempt : attempts) {
                if ("RECORDED".equals(attempt.get(5, TimeUnit.SECONDS).status())) {
                    recordedAttempts++;
                }
            }
            assertEquals(RegistrationChallengeStore.MAX_INCORRECT_ATTEMPTS, recordedAttempts);
            assertEquals(RegistrationChallengeLookup.Status.LOCKED,
                    store.retrieve(pending.challengeId()).status());
            assertEquals("NOT_PENDING", store.recordIncorrectAttempt(pending.challengeId()).status());
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void emailFailureCleanupDeletesOnlyItsOwnPendingChallenge() {
        PendingRegistration pending = pending();
        store.create(pending);

        assertTrue(store.deletePendingAfterEmailFailure(pending.challengeId()));
        assertFalse(store.deletePendingAfterEmailFailure(pending.challengeId()));
        assertEquals(RegistrationChallengeLookup.Status.MISSING, store.retrieve(pending.challengeId()).status());
    }

    private static PendingRegistration pending() {
        Instant now = Instant.now();
        byte[] challengeIdBytes = new byte[32];
        SECURE_RANDOM.nextBytes(challengeIdBytes);
        return new PendingRegistration(
                Base64.getUrlEncoder().withoutPadding().encodeToString(challengeIdBytes),
                "Example Organization",
                "example",
                "Example Admin",
                "admin@example.com",
                "$2a$encoded",
                "a".repeat(64),
                now,
                now.plusSeconds(180));
    }
}
