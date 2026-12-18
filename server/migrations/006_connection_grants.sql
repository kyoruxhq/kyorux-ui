CREATE TABLE connection_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  connection_id uuid NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('user', 'role', 'group')),
  principal text NOT NULL CHECK (length(principal) BETWEEN 1 AND 255),
  provider_key text NOT NULL DEFAULT '',
  user_id uuid REFERENCES users(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('viewer', 'editor', 'admin')),
  CHECK (
    (kind = 'user' AND user_id IS NOT NULL AND principal = user_id::text AND provider_key = '')
    OR (kind IN ('role', 'group') AND user_id IS NULL AND provider_key <> '')
  ),
  UNIQUE (connection_id, kind, principal, provider_key)
);
CREATE INDEX connection_grants_user_idx ON connection_grants (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX connection_grants_provider_idx ON connection_grants (provider_key, kind, principal) WHERE kind <> 'user';

ALTER TABLE sessions ADD COLUMN connection_identity jsonb;
ALTER TABLE mfa_challenges ADD COLUMN connection_identity jsonb;
