# KyUI compatibility

| Change | Console impact | Gateway and plugins |
| --- | --- | --- |
| Harden sign-in failure tracking | Migration `009_login_failure_scopes.sql` separates client password, sign-in MFA and session confirmation counts. Existing sessions are preserved. Upgrade every replica together. | Console-only change. |
| Harden upstream and transformer masking | Healthcheck headers and transformer values are hidden in entity responses and audit snapshots. Keep the redaction marker unchanged to preserve stored values on edit. | Existing gateway configurations are preserved. |
| Harden gateway destination checks | Additional infrastructure and translated IPv6 addresses require explicit IP origins or host CIDRs. | Existing connections to those addresses require an explicit grant. |
| Harden release publishing and verification | A published version tag can be reused only with the same digest. The signing workflow requires a version and digest, and verification checks the exact main-branch workflow identity. CI service images use pinned digests. | Existing images and gateway configurations are preserved. |
| Harden client IP handling and sign-in limits | Forwarded addresses are ignored by default. [Configure trusted proxies](../README.md#reverse-proxies-and-sign-in-limits) before upgrading behind an ingress. Migration `008_login_lockout.sql` starts existing users at zero failures and preserves sessions. Upgrade every replica for shared account lockout. | Console-only change. |
| Harden Admin API requests | Gateway calls and metrics collection now reject all HTTP 3xx responses. Update saved connections to the final URL and supply the token again when changing the URL. | Serve the Admin API and metrics directly at the configured address. |
| Console users, roles, and TOTP MFA | Clients signing in as an MFA-enabled user must handle the `mfaRequired` response and call `POST /api/auth/mfa` with the challenge and a code before requesting authenticated APIs. Password-only sign-in continues to return a session for accounts without MFA. Admin role changes, password resets, and MFA resets invalidate the target's active sessions and sign-in challenges. | Console authentication and user management use the KyUI database. Admin API calls, token handling, gateway versions, and plugin behavior are unchanged. |
| Enterprise OIDC sign-in | OIDC is opt-in and requires HTTPS, a fixed callback and existing users. Local sign-in and the existing MFA API request remain available. Authentication audit consumers see session creation and logout events and should join by `detail.sessionId`. Request logs omit query strings and use server-generated UUIDs as request IDs. | The integration applies to the KyUI console. Admin API calls, gateway versions and gateway plugins keep their existing behavior. |
| OIDC logout and password changes | The next SSO after explicitly signing out in the same browser requests provider reauthentication with `prompt=login`. The provider controls the prompt. OIDC sessions cannot use `POST /api/me/password` and receive 403. The account page uses the additive `canChangePassword` field to show the local password form. | Console-only change. |
| Entity schema errors | On shared entity pages, creating, editing and viewing an entity require a usable schema. If the schema fails to load or has no editable fields, the page displays the error and offers a retry. | The console uses the existing gateway schema endpoints. |
| Global Prometheus form | The collection checkbox saves immediately to the existing per-connection setting with the same permissions as Dashboard → Traffic. Turning it off stops new KyUI samples. The external scrape example uses a Status API URL entered for that form session. | Both consumers can use the same global plugin. Collection changes leave the plugin and its gateway options in place, so Status API scraping continues. Apply the example in Prometheus and configure the Status API listener for the deployment. Service- and route-scoped plugin forms keep their existing behavior. |

Migration `004_users_mfa.sql` keeps existing users and sessions. It adds nullable
MFA fields and a last sign-in timestamp, which remains empty until the next
successful sign-in. The lowercase email constraint matches the existing
bootstrap behavior. Deploy upgraded replicas together before enabling MFA:
older replicas still accept password-only sign-in for every account. The
existing master key is also required to verify TOTP after enrollment.

Migration `005_oidc_sign_in.sql` assigns existing sessions an opaque audit ID
and labels them as local. Sessions remain valid during upgrade. Upgrade every
replica before enabling OIDC. Removing OIDC settings keeps local authentication
available and existing sessions valid until expiry or administrative invalidation.

Migration `007_session_lifecycle.sql` adds timestamps for verified OIDC
permissions and for invalidating outstanding sign-in attempts. Existing OIDC
sessions and OIDC MFA challenges require a new sign-in because they have no
verification timestamp. Local sessions retain their previous idle and absolute
limits. Upgrade every replica before relying on the federated deadline. Active
OIDC sessions now require a new authorization flow after at most 30 minutes.
Audit consumers can use `session.expired` and `session.revoked` alongside
`session.logout` and join these events on the existing `detail.sessionId`.
The manual revocation action requires a local administrator. The gateway,
plugins and gateway API protocol are unaffected.

## Connection-scoped permissions

Migration `006_connection_grants.sql` adds the grant table and nullable session
metadata. Existing installations retain global roles unless
`KYUI_CONNECTION_SCOPED_ACCESS=true`.

With scoped access enabled, the connection list is filtered and entries include
`effectiveRole`. Console administrators use `/api/connection-settings` for
administration. A direct request to an unassigned gateway returns 404, and a
request that exceeds an assigned role returns 403. Old OIDC sessions need a
new sign-in to receive grants. Gateway configuration, plugins, database modes
and the Admin API protocol are unchanged. Review the role and session behavior
before reverting to global access.

## Dashboard traffic metrics

Migration `004_metrics.sql` adds a collection setting and metrics tables to
the console database. Existing connections are collected by default, which
adds an Admin API scrape every 30 seconds and stores seven days of aggregates.
A console administrator with access to the connection can disable collection.
Traffic series require the global Prometheus plugin options on the gateway.
Enabling them from KyUI requires gateway write access and uses the usual plugin
confirmation and audit rules. With scoped access enabled, each metrics endpoint
requires access to the selected connection.

## Gateway OIDC plugin form

The guided form offers the provider presets advertised by the connected
gateway. Generic OIDC and schemas without a provider field use the full
configuration editor. For other providers, advanced settings remain
available. The gateway applies preset defaults to unset settings. Switching
providers preserves explicit values, including an explicit false
`logout_id_token_hint`. Review settings inherited from the old provider before
saving a provider change, since unset values will follow the new preset.

## OpenAPI route import

From Services, upload an OpenAPI 3 JSON document, confirm the upstream Service,
and select operations in the preview. The importer supports literal paths and
parameters that occupy a whole path segment. It reports unsupported operations
and existing route conflicts before applying changes. Uploads are limited to
8 MiB, and each apply or export can select up to 256 operations. Reverse proxies
in front of KyUI must allow up to 9 MiB for the import request. OpenAPI security policy
and server overrides on individual operations stay outside the import.

On writable connections, applying the import creates missing entities using
the usual permissions, production confirmation, and audit log. Repeating an
import skips equivalent entities. In DB-less or KIC, download a declarative
fragment to incorporate into the existing deployment configuration.

## Gateway connections and account controls

Use the same settings on every replica. Upgrade the server and browser assets
together. The following defaults apply to existing deployments.

### Harden gateway connection validation

Use the final HTTP or HTTPS Admin API URL. A base path is supported. Remove
credentials, queries and fragments, including empty delimiters. KyUI does
not follow redirects. Hostnames must resolve at initial setup, save and test.
Stored connections also pass the destination checks when used. Connection
tests record the actor, result, connection ID when supplied and valid URL in
the audit log.

- Set `KYUI_ALLOWED_GATEWAY_ORIGINS` to comma-separated origins such as
  `https://gateway.example.com:8444,http://localhost:8001`. Scheme and port
  must match. Do not include base paths.
- Set `KYUI_ALLOWED_GATEWAY_CIDRS` to comma-separated IPv4 or IPv6 networks
  such as `10.24.0.0/16,2001:db8:42::/48`. These grants apply to all ports.
- If either list is set, the origin must match or every resolved address must
  be in an allowed network. With both unset, private networks and loopback
  remain available and a startup warning is logged. Limit production
  connections to the required gateways.
- KyUI checks every new socket, including connections for metrics. Link-local
  networks `169.254.0.0/16` and `fe80::/10` and infrastructure addresses
  `fd00:ec2::/32`, `100.100.100.200` and `168.63.129.16` require an explicit
  IP origin or a dedicated CIDR. Use a /32 or /128 for a single address.
  A hostname grant alone does not permit these addresses.
  The same restriction applies to IPv4 representations of these IPv4
  destinations in IPv6, including 6to4, and to the NAT64 prefixes
  `64:ff9b::/96` and `64:ff9b:1::/48`. Grant an exact IP origin or
  /128 CIDR if a translated IPv6 gateway address is intentional.

### Harden account and MFA checks

Migration `009_login_failure_scopes.sql` clears the previous combined failure
counts and preserves existing sessions and enrolled MFA. Password failures
are tracked in PostgreSQL by account and address (IPv6 /64, with mapped IPv4
addresses normalized). Up to 128 recent addresses per account are retained
and expired records are periodically removed. Unknown emails use a fixed
number of anonymous counter buckets. After ten times the configured limit,
local password requests wait one second without holding a database lock.
SSO and session confirmation checks have independent limits. Sign-in MFA
failures, including recovery codes, share an account limit across local
and OIDC challenges. Each sign-in challenge still allows five failures.
`KYUI_ACCOUNT_FAILURE_LIMIT` changes the threshold for temporary lockout
(default 10). Set it to `0` or set `KYUI_LOGIN_LOCKOUT=false` on all replicas
to use only the route and challenge limits.

Send `currentPassword` for `POST /api/me/mfa/setup` and with `code` for
`POST /api/me/mfa/confirm`. Administrators resetting another user's MFA via
`POST /api/users/:id/mfa/reset` supply their own current KyUI password.
This also applies to linked accounts signed in through OIDC. Use the local
KyUI password, never the identity provider password. Set
`KYUI_MFA_REQUIRE_PASSWORD=false` for the previous enrollment and reset
requests. Disabling your own MFA still requires both password and code.

### Harden plugin permissions and secret masking

Creating or updating a restricted plugin, including toggling it on or off,
requires the effective gateway admin role. With scoped grants enabled the
connection grant determines this role. The default `KYUI_ADMIN_ONLY_PLUGINS`
list covers function plugins and logging plugins with Lua settings.

```text
pre-function,post-function,serverless-functions,aws-lambda,azure-functions,file-log,http-log,tcp-log,udp-log,syslog,loggly
```

A comma-separated override replaces the entire list. Include any custom
plugins that execute code. An explicit empty string restores editor writes.
Editors retain deletion rights and can change services and routing. Grant
this role only to trusted gateway operators.

KyUI hides restricted plugin configurations from non-admins and in audit
snapshots. For other configurations it masks encrypted and referenceable
fields, common credential names, headers and query strings recursively.
Request and response transformer body, URI and JSON values are also masked.
Upstream active healthcheck headers are always masked, including when a
connection uses a read-write token.
Keep the mask unchanged on edit to retain the stored value. The audit view
also applies current name rules to earlier entries. Existing database records
and backups remain unchanged. Review their retention and access separately.
`KYUI_MASK_PLUGIN_FIELDS=false` restores encrypted-field-only matching for
readable plugin schemas, including transformer values. Unreadable schemas
still hide the whole configuration.
