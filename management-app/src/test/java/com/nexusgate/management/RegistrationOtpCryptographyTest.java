package com.nexusgate.management;

import com.nexusgate.management.config.RegistrationOtpProperties;
import com.nexusgate.management.service.RegistrationOtpCryptography;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RegistrationOtpCryptographyTest {

    private final RegistrationOtpCryptography cryptography;

    RegistrationOtpCryptographyTest() {
        RegistrationOtpProperties properties = new RegistrationOtpProperties();
        properties.setHmacSecret("0123456789abcdef0123456789abcdef");
        cryptography = new RegistrationOtpCryptography(properties);
    }

    @Test
    void challengeAndOtpHaveRequiredCryptographicRepresentations() {
        String challengeId = cryptography.newChallengeId();
        String otp = cryptography.newOtp();

        assertEquals(43, challengeId.length());
        assertTrue(challengeId.matches("[A-Za-z0-9_-]{43}"));
        assertEquals(6, otp.length());
        assertTrue(otp.matches("[0-9]{6}"));
        assertNotEquals(challengeId, cryptography.newChallengeId());
    }

    @Test
    void otpHmacIsBoundToChallengeEmailAndPurposeAndComparedConstantTime() {
        String otp = "048219";
        String hmac = cryptography.otpHmac("challenge-id", "admin@example.com",
                RegistrationOtpCryptography.PURPOSE, otp);

        assertTrue(cryptography.matches(hmac, cryptography.otpHmac("challenge-id", "admin@example.com",
                RegistrationOtpCryptography.PURPOSE, otp)));
        assertFalse(cryptography.matches(hmac, cryptography.otpHmac("other-challenge", "admin@example.com",
                RegistrationOtpCryptography.PURPOSE, otp)));
        assertFalse(cryptography.matches(hmac, cryptography.otpHmac("challenge-id", "other@example.com",
                RegistrationOtpCryptography.PURPOSE, otp)));
        assertFalse(cryptography.matches(hmac, cryptography.otpHmac("challenge-id", "admin@example.com",
                "PASSWORD_RESET", otp)));
        assertFalse(cryptography.matches(hmac, cryptography.otpHmac("challenge-id", "admin@example.com",
                RegistrationOtpCryptography.PURPOSE, "482190")));
    }
}
