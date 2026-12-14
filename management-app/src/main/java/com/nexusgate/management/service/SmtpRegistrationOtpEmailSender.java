package com.nexusgate.management.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.MailSender;
import org.springframework.stereotype.Service;

@Service
public class SmtpRegistrationOtpEmailSender implements RegistrationOtpEmailSender {

    private final MailSender mailSender;
    private final String fromAddress;

    public SmtpRegistrationOtpEmailSender(
            MailSender mailSender,
            @Value("${management.registration.email.from:no-reply@localhost}") String fromAddress) {
        this.mailSender = mailSender;
        this.fromAddress = fromAddress;
    }

    @Override
    public void sendOrganizationRegistrationOtp(String recipient, String otp) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(fromAddress);
        message.setTo(recipient);
        message.setSubject("Verify your NexusHub organization registration");
        message.setText("""
                Your organization administrator email verification code is:

                %s

                This code expires in three minutes. If you did not request this registration, you can ignore this email.
                """.formatted(otp));
        mailSender.send(message);
    }
}
