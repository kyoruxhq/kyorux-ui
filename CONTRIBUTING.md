# Contributing to KyUI

Thanks for helping with KyUI, the admin console for Kyorux API Gateway. Bug
reports, reproductions, documentation fixes, design feedback and pull request
reviews are all contributions.

## Open an issue

- **Suspected vulnerabilities:** follow the
  [private reporting process](SECURITY.md#reporting-a-vulnerability). Keep
  vulnerability details out of issues, discussions and pull requests.
- **Bugs:** use the [bug report form](https://github.com/kyoruxhq/kyorux-ui/issues/new?template=bug_report.yml).
  Include the KyUI and gateway versions, the steps to reproduce, and the
  expected and actual behavior, with secrets removed.
- **Features:** use the [feature request form](https://github.com/kyoruxhq/kyorux-ui/issues/new?template=feature_request.yml)
  and describe the use case. Discuss large features in an issue before
  starting the work.
- **Gateway behavior** (Admin API, plugins, proxy): report it to the Kyorux
  gateway project.

## Develop

- Node.js 26 LTS (`.nvmrc`), npm workspaces: `server/` (Fastify 5, TypeScript
  strict, PostgreSQL via `pg`, SQL migrations in `server/migrations`) and
  `web/` (React 19, Vite, TanStack Query).
- `npm ci`, then `npm run typecheck`, `npm test` and `npm run build`. The server
  tests need a PostgreSQL database they can reset:
  `KYUI_TEST_DATABASE_URL=postgres://... npm test`.
- End-to-end tests (Playwright) live in `e2e/` and run against the Compose
  stack from the [README](README.md#quick-start) (`KYUI_URL`).
- Styles come only from the design tokens in `web/src/styles/tokens.css`.

### Rules the code follows

- The browser never talks to the gateway Admin API; only the server does, with
  its own token.
- Every server route checks the user's role, and request bodies are validated
  with strict schemas that reject unknown fields.
- Admin API paths are built only from the entity allowlist in
  `server/src/lib/entities.ts`, never from free text.
- Secrets are redacted in every response and in the audit log, and every
  write is audited.
- No secrets in code, tests or images.

## Submit a pull request

1. Start from current `main` and use a branch such as `feat/...`, `fix/...`,
   `docs/...` or `chore/...`.
2. Keep commits focused, with a present-tense subject.
3. Fill in [the PR template](.github/pull_request_template.md): what changed
   and why, the compatibility impact (update
   [docs/compatibility.md](docs/compatibility.md) for changes that affect
   existing installations), dependencies, and the checks you ran.
4. Write code, comments, documentation, commits and PRs in English.
5. Pull requests are merged with CI green and maintainer approval.

By contributing, you agree that your contribution is licensed under the
[GNU Affero General Public License v3.0 only](LICENSE).

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md). Report
unacceptable behavior to conduct@kyorux.com.
