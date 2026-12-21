-- Previous counters mixed several factors and cannot be carried forward safely.
UPDATE users SET failed_logins = 0, last_failed_login_at = NULL, locked_until = NULL;

ALTER TABLE users
  ADD COLUMN confirmation_failed_logins integer NOT NULL DEFAULT 0,
  ADD COLUMN confirmation_last_failed_at timestamptz,
  ADD COLUMN confirmation_locked_until timestamptz;

CREATE TABLE password_failures (
  account_key text NOT NULL,
  client text NOT NULL,
  failures integer NOT NULL,
  last_failed_at timestamptz NOT NULL,
  locked_until timestamptz,
  PRIMARY KEY (account_key, client)
);
CREATE INDEX password_failures_expiry ON password_failures (last_failed_at);
