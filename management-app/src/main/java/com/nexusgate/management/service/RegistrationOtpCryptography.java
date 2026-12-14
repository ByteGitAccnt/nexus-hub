package com.nexusgate.management.service;

import com.nexusgate.management.config.RegistrationOtpProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;

@Component
public class RegistrationOtpCryptography {

    public static final String PURPOSE = "ORG_REGISTRATION";
    private static final String COMPLETION_PURPOSE = "ORG_REGISTRATION_COMPLETION";
    private static final int OTP_BOUND = 1_000_000;

    private final byte[] secret;
    private final SecureRandom secureRandom;

    @Autowired
    public RegistrationOtpCryptography(RegistrationOtpProperties properties) {
        this(properties, new SecureRandom());
    }

    RegistrationOtpCryptography(RegistrationOtpProperties properties, SecureRandom secureRandom) {
        this.secret = properties.getHmacSecret().getBytes(StandardCharsets.UTF_8);
        this.secureRandom = secureRandom;
    }

    public String newChallengeId() {
        return newRandomToken();
    }

    public String newProcessingToken() {
        return newRandomToken();
    }

    private String newRandomToken() {
        byte[] random = new byte[32];
        secureRandom.nextBytes(random);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(random);
    }

    public String newOtp() {
        return String.format(Locale.ROOT, "%06d", secureRandom.nextInt(OTP_BOUND));
    }

    public String otpHmac(String challengeId, String normalizedEmail, String purpose, String otp) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(canonicalInput(
                    challengeId, normalizedEmail, purpose, otp)));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable", exception);
        }
    }

    public String completedOtpHmac(String challengeId, String otp) {
        return otpHmac(challengeId, "", COMPLETION_PURPOSE, otp);
    }

    public boolean matches(String expectedHmac, String submittedHmac) {
        if (expectedHmac == null || submittedHmac == null) {
            return false;
        }
        if (!expectedHmac.matches("[0-9a-f]{64}") || !submittedHmac.matches("[0-9a-f]{64}")) {
            return false;
        }
        return MessageDigest.isEqual(
                HexFormat.of().parseHex(expectedHmac),
                HexFormat.of().parseHex(submittedHmac)
        );
    }

    private static byte[] canonicalInput(String challengeId, String email, String purpose, String otp) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (DataOutputStream output = new DataOutputStream(bytes)) {
                writeField(output, challengeId);
                writeField(output, email);
                writeField(output, purpose);
                writeField(output, otp);
            }
            return bytes.toByteArray();
        } catch (IOException exception) {
            throw new IllegalStateException("Could not encode OTP HMAC input", exception);
        }
    }

    private static void writeField(DataOutputStream output, String value) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        output.writeInt(bytes.length);
        output.write(bytes);
    }
}
