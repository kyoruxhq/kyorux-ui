ALTER TABLE users ADD COLUMN sessions_revoked_at timestamptz;
ALTER TABLE sessions ADD COLUMN oidc_verified_at timestamptz;
ALTER TABLE mfa_challenges ADD COLUMN oidc_verified_at timestamptz;

CREATE INDEX sessions_absolute_expiry_idx ON sessions (expires_at);
