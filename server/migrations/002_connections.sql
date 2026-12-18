-- Phase 1: Kyorux connections managed in the console (spec section 6).
-- The Admin API token is stored encrypted (AES-256-GCM with the console
-- master key, bound to the row id); it is never returned to the browser.
CREATE TABLE connections (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name         text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
  url          text NOT NULL,
  env          text NOT NULL DEFAULT 'play' CHECK (env ~ '^[a-z0-9-]{1,16}$'),
  token_enc    text,
  tls_insecure boolean NOT NULL DEFAULT false,
  ca_pem       text,
  read_only    boolean NOT NULL DEFAULT false,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);
