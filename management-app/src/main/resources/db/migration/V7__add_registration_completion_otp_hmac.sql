ALTER TABLE registration_completions
    ADD COLUMN otp_hmac VARCHAR(64),
    ADD COLUMN challenge_expires_at TIMESTAMPTZ;
