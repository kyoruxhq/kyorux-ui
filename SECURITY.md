# Security

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a
vulnerability.** Report it privately, by either of these:

- [GitHub private vulnerability reporting](../../security/advisories/new)
  (preferred: it keeps the report, our discussion and the fix in one private
  place);
- e-mail to **security@kyorux.com**.

Please include the KyUI version or image digest, the Kyorux gateway version it
was connected to, the configuration needed to reproduce the issue, its impact
as you understand it, and a proof of concept if you have one.

### What happens next

| Step | Target |
|---|---|
| Acknowledgement of your report | 3 business days |
| First assessment (confirmed or not, severity) | 7 days |
| Fix released | See [patching targets](#patching-targets) below |

We fix the issue in a private security advisory, publish the advisory and the
fixed release at the same time, and credit you unless you prefer otherwise.
We ask you to keep the details private until then, and in any case for no more
than 90 days from your report. If the issue is being actively exploited, we
publish sooner.

### Scope

- **KyUI code, configuration and container image**: report it here.
- **The Kyorux gateway** (Admin API, plugins, proxy): report it to Kyorux
  through the same channels; we route it.
- **Third-party components** (Node.js, npm packages, Wolfi packages): report
  them to their projects; we pick up their fixes.

We do not take legal action against good-faith research that respects this
policy, avoids harm to users and data, and does not test against systems you
do not own.

## Supported versions

| Version | Supported |
|---|---|
| `main` and the latest release | Yes |

## How it is kept up to date

- **npm dependencies** are reviewed weekly through Dependabot, and
  `npm audit` runs on the production dependencies in CI.
- **Base images** (official Node.js build stage, Wolfi runtime) are pinned by
  digest and updated weekly; system libraries are patched at build time.
- **Images** are scanned with Trivy on every build and shipped with an SPDX
  SBOM.

## Patching targets

| Severity (affecting KyUI as built) | Fix released, once an upstream fix exists |
|---|---|
| CRITICAL, or actively exploited | 72 h |
| HIGH | 7 days |
| MEDIUM | next release |
| LOW | next release, as convenient |
