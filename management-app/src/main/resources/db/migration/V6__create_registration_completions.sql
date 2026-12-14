CREATE TABLE registration_completions (
    challenge_id VARCHAR(64) PRIMARY KEY,
    organization_id UUID NOT NULL,
    completed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_registration_completions_organization UNIQUE (organization_id),
    CONSTRAINT fk_registration_completions_organization
        FOREIGN KEY (organization_id) REFERENCES organizations (id)
);
