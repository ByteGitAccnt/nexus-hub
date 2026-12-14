package com.nexusgate.management.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties(RegistrationOtpProperties.class)
public class RegistrationOtpConfiguration {
}
