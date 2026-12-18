ALTER TABLE sessions
  ADD COLUMN audit_id uuid NOT NULL DEFAULT gen_random_uuid(),
  ADD COLUMN auth_method text NOT NULL DEFAULT 'local' CHECK (auth_method IN ('local', 'oidc'));

ALTER TABLE mfa_challenges
  ADD COLUMN auth_method text NOT NULL DEFAULT 'local' CHECK (auth_method IN ('local', 'oidc'));

CREATE TABLE oidc_login_attempts (
  state_hash text PRIMARY KEY,
  browser_hash text NOT NULL,
  verifier_enc text NOT NULL,
  nonce text NOT NULL,
  expires_at timestamptz NOT NULL
);
CREATE INDEX oidc_login_attempts_expires_at ON oidc_login_attempts (expires_at);
