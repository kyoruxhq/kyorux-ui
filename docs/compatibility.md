# KyUI compatibility

| Change | Console impact | Gateway and plugins |
| --- | --- | --- |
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
