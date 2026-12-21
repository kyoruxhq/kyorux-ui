<p align="center">
  <img src="web/public/kyorux-symbol.svg" alt="Kyorux" width="140">
</p>

<h1 align="center">KyUI</h1>

KyUI is the open source admin console for
[Kyorux API Gateway](https://kyorux.com/), the API gateway that runs your Kong
Gateway OSS 3.x configuration. It manages one or more Kyorux gateways through their Admin
API from a browser, with its own users, roles, MFA and audit log, in the
place of Kong Manager or Konga.

<p align="center">
  <a href="https://kyorux.com/docs/kyui/">
    <img src="https://kyorux.com/media/kyui-tour.gif" width="800"
      alt="KyUI tour: sign in, the dashboard with the gateway version and live traffic charts, importing an OpenAPI spec as a service and routes, and the plugin catalog.">
  </a>
</p>

<p align="center">
  <a href="https://kyorux.com/">Website</a> ·
  <a href="https://kyorux.com/docs/kyui/">Docs</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

## Features

- **Several gateways.** Connections to any number of Kyorux gateways, each
  marked as read-only or live. Writes to a live gateway need a typed
  confirmation; Admin API tokens are stored encrypted and never sent to the
  browser.
- **Gateway configuration.** Services and routes (including import from an
  OpenAPI document), plugins with a catalog and forms built from the gateway's
  plugin schemas, consumers and credentials (TTL, ACL groups, an access view
  per consumer), upstreams and targets with live health, and certificates with
  expiry warnings.
- **Traffic.** A dashboard with request, latency and status charts collected
  from the gateway's Prometheus metrics.
- **Access control.** Console users with `viewer`, `editor` and `admin` roles,
  optional per-gateway grants, TOTP MFA with recovery codes, and OpenID Connect
  sign-in.
- **Audit.** Every change made through the console is recorded with the user,
  the gateway and the changed fields.
- **Secure defaults.** Secrets are redacted in every response and in the audit
  log, sessions live in PostgreSQL, and the container image is a non-root
  Wolfi image scanned with Trivy and shipped with an SBOM.

## Quick start

KyUI needs PostgreSQL and a Kyorux gateway with Admin API authentication on.
The Compose file in this repository starts all three on your machine:

```bash
git clone https://github.com/kyoruxhq/kyorux-ui.git kyui && cd kyui
cp .env.example .env
# Create the console's Admin API token; put the token and its "console:rw:..."
# line in .env, and fill in the other secrets (see the comments in .env).
docker run --rm --entrypoint kong ghcr.io/kyoruxhq/kyorux-gateway:main \
  kyorux admin-token --name console --role rw
docker build -t kyui:dev .  # on Apple Silicon VMs add --build-arg OPENSSL_armcap=0
docker compose up -d        # PostgreSQL + Kyorux (Admin API auth on) + KyUI
```

Open http://localhost:8080 and sign in with `KYUI_BOOTSTRAP_ADMIN_EMAIL` and
`KYUI_BOOTSTRAP_ADMIN_PASSWORD`. The first gateway connection is created from
`KYUI_KYORUX_*`; add more under **Connections**.

This setup serves KyUI over plain HTTP for local use. In production, run it
behind TLS with `KYUI_COOKIE_SECURE=true`, keep `KYUI_MASTER_KEY` in your secret
storage (the stored Admin API tokens cannot be read without it), and point
`KYUI_DATABASE_URL` at your PostgreSQL. See the
[KyUI documentation](https://kyorux.com/docs/kyui/) for deployment details and
the [gateway OpenID Connect guide](https://kyorux.com/docs/guides/oidc/) for
sign-in with an identity provider.

## Reverse proxies and sign-in limits

KyUI now trusts **no proxies by default**. Rate limits and audit records use
the socket peer unless you configure `KYUI_TRUST_PROXY` on every replica.
Behind a reverse proxy, the default groups all clients of that proxy together.

- Prefer a comma-separated list of proxy IP addresses or CIDRs, for example
  `192.0.2.10,2001:db8:1::/64`. KyUI walks from the socket peer through
  `X-Forwarded-For` from right to left and stops at the first untrusted address.
- For a fixed chain, use a hop count such as `1` for one proxy. Only use this
  when every request crosses exactly that many trusted proxies and clients
  cannot connect directly. Have the edge proxy replace incoming forwarding
  headers and each subsequent proxy append its peer address.
- Unset, empty, `false` and `0` use the socket peer. The legacy `true` setting
  trusts the entire chain. Use it only when the edge controls every forwarded
  value and the proxy is the only way to reach KyUI.

For **Compose**, put `KYUI_TRUST_PROXY=192.0.2.10` in `.env` and recreate
the KyUI service. For **Helm**, configure the chart's container environment
so the rendered KyUI Deployment includes the following entry. Substitute the
actual ingress addresses seen by the KyUI pods.

```yaml
env:
  - name: KYUI_TRUST_PROXY
    value: "192.0.2.10,2001:db8:1::/64"
```

In addition to per-IP limits, PostgreSQL tracks sign-in failures across
replicas. By default, ten incorrect passwords temporarily lock password
sign-in for that account and client address (IPv4 address or IPv6 /64).
After 100 counted password failures for the account, further local sign-in
requests wait one second. A valid password from another address can still
sign in, and SSO is independent of local password failures.

Sign-in MFA codes have a separate account-wide limit shared by local and
SSO challenges. Password and MFA confirmation checks from active sessions
have their own limit. Temporary locks start at 30 seconds and double with
each new counted failure after expiry, up to 15 minutes. Requests during
a lock leave its deadline unchanged. Counts expire after 30 minutes without
a counted failure. Password changes and administrator password or MFA resets
clear the account's counters. A successful local password check clears its
address count and aggregate count. Successful sign-in clears the sign-in MFA
count. Existing sessions remain active during lockout.

Set `KYUI_ACCOUNT_FAILURE_LIMIT` to change the temporary lockout threshold
(the aggregate password delay starts at ten times that value). Set it to
`0` or set `KYUI_LOGIN_LOCKOUT=false` on all replicas to use only the IP
and challenge limits.

## Develop

- Node.js 26 LTS (`.nvmrc`), npm workspaces: `server/` (Fastify 5 +
  PostgreSQL) and `web/` (React 19 + Vite).
- `npm ci`, `npm run typecheck`, `npm test` (the server tests need PostgreSQL:
  set `KYUI_TEST_DATABASE_URL`), `npm run build`.
- End-to-end tests: `e2e/` (Playwright) against a running stack (`KYUI_URL`).
- See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## Security notes

- The browser never talks to the Kyorux Admin API; the Admin API token lives only in the backend.
- Configure the final Admin API URL in Connections or `KYUI_KYORUX_URL` for initial setup. KyUI rejects HTTP 3xx responses for gateway requests, including metrics.
- No secrets in code or images: database URL, bootstrap admin and Kyorux token come from the environment.
- Sessions live in PostgreSQL (only their SHA-256), so they survive restarts and work across replicas.

See [gateway connections and account controls](docs/compatibility.md#gateway-connections-and-account-controls)
for destination allowlists, sign-in limits, MFA password checks, admin-only
plugins, secret masking and upgrade settings.

## Enterprise sign-in with OIDC

1. Keep a working local KyUI administrator for recovery and test their password and MFA before enabling SSO.
2. Register a confidential web application with one trusted provider. Enable Authorization Code with PKCE (S256) and `client_secret_basic`. Register the exact public HTTPS callback, for example `https://console.example.test/api/auth/oidc/callback`. The provider must publish HTTPS discovery, token, authorization and JWKS endpoints.
3. Set `KYUI_COOKIE_SECURE=true` and all of `KYUI_OIDC_ISSUER`, `KYUI_OIDC_CLIENT_ID`, `KYUI_OIDC_CLIENT_SECRET`, `KYUI_OIDC_CALLBACK_URL` and `KYUI_OIDC_SUBJECTS` in the KyUI server environment. Use the exact discovery issuer. Keep the client secret in deployment secret storage. Configure every replica identically and enable SSO after every replica has the new version and shares the same database and master key.
4. Set `KYUI_OIDC_SUBJECTS` to a JSON array of explicit pairings. For example, `[{"subject":"provider-issued-subject","userId":"436202a3-06a0-4760-b3e0-e9fb4f579d4c"}]`. Get the user UUID from KyUI's administrator users API and confirm the IdP's immutable subject for this application. The pairing is required even if the identity has a matching email, app role or group. Linked users must complete KyUI TOTP or use a recovery code if it is enrolled. Set the SSO MFA policy at the IdP too.
5. Verify successful sign-in, the linked account's role, an unlinked identity denial, and explicit logout. KyUI audit records can be joined using `detail.sessionId`. It contains an opaque ID for reporting. Configure any external proxy or APM access logs to drop the callback query string and omit authentication cookies, headers and bodies.

To disable SSO, remove the five OIDC provider settings from step 3 on every replica and restart. Existing federated sessions retain their permission deadline unless explicitly revoked. If access must end immediately, remove the provider application assignment or the KyUI subject mapping and use **Revoke sessions** for that user as described below.

## Connection-scoped permissions

Set `KYUI_CONNECTION_SCOPED_ACCESS=true` on every replica to activate grants per gateway. Without it the console uses the global roles. Upgrade all replicas before enabling the setting. Prepare grants and test a local administrator before cutover. That administrator manages users, connection settings, grants and the audit log. Gateway data access for that administrator also needs a grant.

While signed in through the local administrator account, use its authenticated session and existing CSRF header for mutation requests:

| Method and path | Use |
| --- | --- |
| `GET /api/connection-settings` | List configured connections and their IDs. |
| `GET /api/users` | Look up a user ID for a local grant. |
| `GET /api/connection-settings/:id/grants` | List grants and their IDs. |
| `PUT /api/connection-settings/:id/grants` | Create or replace a grant with `{"kind":"role","principal":"Staging.Editor","role":"editor"}`. |
| `DELETE /api/connection-settings/:id/grants/:grantId` | Revoke a grant. |

Use `kind: "user"` with an existing KyUI user UUID for a password session. Use `kind: "role"` with an exact app role value from the provider's signed ID token or `kind: "group"` with an immutable group ID emitted in that token. Provider mappings are bound to the configured issuer and client. The most permissive applicable grant wins on each connection. Missing or invalid claims grant no access through that claim. Group overage grants no group access. Prefer application roles for providers such as Microsoft Entra.

A `viewer` can read gateway data, an `editor` can also edit entities and upstream targets, and an `admin` can also reveal stored consumer credentials on that connection. Read-only and live-write confirmations still apply. Testing a stored connection requires a local console administrator and at least viewer access to that connection. Provider grants never confer console administration.

Existing OIDC sessions need to sign in again after scoped mode is enabled. Adding or changing a KyUI grant takes effect at the next OIDC sign-in. Removing a grant takes effect on the next request. Provider-side role changes become visible to KyUI when the provider issues fresh claims. Disabling scoped mode restores global roles, which may broaden gateway access. Review global roles before rolling back.

## Federated session operations

- `KYUI_OIDC_SESSION_MAX_MINUTES` defaults to `30` and accepts whole minutes from `1` through `30`. Set the same value on every replica. The deadline starts when KyUI verifies the provider's response, including when a KyUI MFA step follows. KyUI requires a new authorization flow after the deadline even during active use. The provider may reuse its own sign-in session. The configured idle and absolute deadlines still apply, and local password sessions keep using those two deadlines.
- Use a local administrator and choose **Users → Revoke sessions** for the affected user. The API equivalent is `POST /api/users/:id/sessions/revoke` with the administrator's session and CSRF header. The response includes the number of session rows removed. This invalidates local and federated sessions and outstanding sign-in attempts for that account across replicas. Account offboarding also requires removing the relevant provider assignment or pairing and reviewing any local gateway grants or password access. An administrator can revoke their own active session through **Sign out**.
- Audit events include `session.logout` for explicit sign-out, `session.expired` for `idle_timeout`, `absolute_timeout` or `federated_reauthentication_required`, and `session.revoked` for administrator and account changes. Join these to `session.created` by `detail.sessionId`. `user.sessions_revoked` records the administrator action and count. Review through a local administrator during provider outages.
- After **Log out** from an OIDC session, the next SSO in the same browser requests provider reauthentication so a user can switch accounts. The provider controls the prompt. Manage SSO passwords at the identity provider. A local password change requires a local sign-in.
- For credential rotation, create a replacement provider credential while the old one is still valid, if the provider supports overlap. Update the deployment secret on every replica, verify fresh SSO and audit on each replica, then retire the previous credential. Keep local administration working throughout. If verification fails, restore the previous credential on every replica before retiring it. Follow the provider's rotation and invalidation policy for compromised credentials.

### Pilot checklist

1. Use a test account and one read-only gateway grant bound to an app role. For Keycloak, map the role to a multivalued `roles` claim in the ID token and require S256 for the confidential client. For Microsoft Entra, use a single-tenant app registration and the tenant-specific v2.0 issuer, register the callback as a Web redirect URI, and assign the test user an application role. Verify the user's immutable subject from this application and store the secret in deployment secret storage.
2. Sign in with the role, then remove its provider assignment while the user continues using KyUI. Record the removal time in UTC, last successful gateway request, first denied request, next sign-in result, and the opaque KyUI audit ID. Check a direct gateway request too. A provider that keeps emitting the removed role can extend access through a new session. Measure that propagation separately from the KyUI deadline. For urgent removal, remove the affected KyUI grant or account access and revoke its sessions.
3. Repeat with an unlinked account and an unavailable provider, then verify local recovery sign-in with MFA. Rehearse credential rotation and rollback using the procedure above. Have the pilot operator review the redacted audit trail.
4. Record any requirement for automated account provisioning or deprovisioning for a SCIM follow-up. For a directory that only supports SAML, evaluate an identity broker that exposes OIDC to KyUI.

## Image provenance

Release images are signed with keyless cosign from this repository (recorded in a public transparency log). Verify one with:

```bash
cosign verify ghcr.io/kyoruxhq/kyorux-ui:1.0.2 \
  --certificate-identity 'https://github.com/kyoruxhq/kyorux-ui/.github/workflows/sign-release.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Release version tags are immutable in CI. The signing workflow requires the
published version and its matching digest and runs from the main branch.

## License

KyUI is licensed under the [GNU Affero General Public License v3.0 only](LICENSE)
(`AGPL-3.0-only`). See [NOTICE](NOTICE) for copyright and third-party notices.
