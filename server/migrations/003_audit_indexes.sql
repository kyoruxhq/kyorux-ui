-- Console audit view (spec parity 2.4): filters by action, user and connection.
CREATE INDEX audit_action ON audit (action, id DESC);
CREATE INDEX audit_user_email ON audit (user_email, id DESC);
CREATE INDEX audit_connection ON audit ((detail -> 'connection' ->> 'id'), id DESC);
