package com.nexusgate.management.model;

public record RegistrationChallengeLookup(Status status, RegistrationChallenge challenge) {

    public enum Status {
        READY,
        MISSING,
        EXPIRED,
        WRONG_PURPOSE,
        NOT_PENDING,
        LOCKED
    }
}
