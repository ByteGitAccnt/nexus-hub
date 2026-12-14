package com.nexusgate.management.service;

public interface RegistrationOtpEmailSender {

    void sendOrganizationRegistrationOtp(String recipient, String otp);
}
