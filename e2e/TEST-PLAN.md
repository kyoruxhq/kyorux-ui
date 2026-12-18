# KyUI UI test plan

The release-critical paths are sign-in, session end, access to the selected gateway and safe writes. Exercise them against the built KyUI image, PostgreSQL and the Kyorux image with Admin API authentication enabled. Each browser job gets its own stack and runs one worker to keep gateway mutations and login rate limits predictable. Every test starts with a fresh browser context.

## Coverage

| Priority | Area | Automated checks |
| --- | --- | --- |
| P0 | Sign-in and sessions | Invalid password, keyboard sign-in, logout and denied session reuse, server-side absolute expiry, TOTP enrolment and sign-in, one-use recovery code, session revocation after MFA reset. |
| P0 | Gateway access | Admin, editor and viewer controls and permissions, the last-administrator safeguard, switching between three connections, and remembering the selection on reload. |
| P0 | Read-only regression | A database gateway reached with an `ro` token and a separate DB-less gateway with an `rw` token. Both show View and Close on Services and Routes, hide write controls and reject a valid service create with an explanatory response. A database gateway with an `rw` token is the writable control. |
| P0 | Secret lifetime and CSP | Generated passwords, TOTP setup details, recovery codes and revealed API keys leave the DOM when the operator closes or leaves their view. Fail on CSP violation events. The credential flows run with recording disabled and without an HTML reporter. |
| P1 | Gateway configuration | Existing service and route CRUD, plugin catalog and forms, OpenAPI import, consumers and credentials, upstream health, certificates, dashboard metrics and audit changes. Includes frontend validation and a rejected gateway write. |
| P1 | Lists | Real 53-service fixture exercises forward and backward pagination, tag search, paging reset and no results. The read-only and switching tests also check that another gateway's rows stay out of the selected list. |
| P1 | Accessibility | Axe WCAG A/AA checks on Sign in, Dashboard (including Traffic), Services, Routes, Consumers, Plugins, Upstreams, Certificates, Connections, Audit log, Users and My account in both themes. Keyboard login, MFA code focus, navigation, OpenAPI initial and return focus, validation description and native delete confirmation. |
| P1 | Responsive | Real sign-in and logout, dashboard and primary navigation, list layout, a service form and its validation, and confirmation at phone and tablet sizes. |
| P1 | Browser health and visual review | Checked browser contexts fail on uncaught exceptions, console errors, CSP violations, unexpected failed requests and HTTP 4xx/5xx. Expected errors have test-local method/path/status rules. Main-page screenshots are attached for review per desktop browser and theme. |

## Browser and viewport matrix

| Project | Viewport | Coverage |
| --- | --- | --- |
| Chromium | 1280 × 900 | Existing flows, gateway regressions, accessibility and screenshots in both themes |
| Firefox | 1280 × 900 | Same desktop suite |
| WebKit | 1280 × 900 | Same desktop suite |
| Mobile | 390 × 844 | Chromium touch viewport, responsive sign-in, navigation, lists and forms |
| Tablet | 768 × 1024 | Chromium touch viewport, same responsive flows |

## Running and reviewing

Run **UI tests** from Actions or use:

```sh
gh workflow run ui-tests.yml --ref <branch> -f browser=all
```

Choose `chromium`, `firefox`, or `webkit` to investigate one engine. The
Chromium job includes the two responsive projects. If GitHub has not
registered the workflow yet, applying the `ui-tests` label to a
same-repository PR runs all three engines. Remove and add the label for a
fresh commit or dispatch the registered workflow by branch. The workflow runs on GitHub-hosted runners, or on the maintainers'
ephemeral x64 runners when `KYORUX_SELF_HOSTED` is `true`, with all
browser and Node commands inside the version-matched Playwright container.

Open the HTML report in the `ui-tests-<browser>` artifact. The
report includes main-page screenshots and, on ordinary test failures, traces
and screenshots. Credential flows use only the CI test summary and run
outside the uploaded paths. The original image job retains its
`users-*` exclusion. The Playwright storage state is temporary and lives
outside the artifact paths. The browser uses a loopback HTTP origin so
Chromium enforces the opener policy. Screenshots and axe run in a separate
context because the tools inject temporary styles. Page health and CSP
are checked in the regular context with the original policy enforced. The workflow destroys the stack and databases
after each job.

A test failure starts with the failing assertion, browser, screenshot,
trace and unexpected browser errors. Fix test or fixture problems in this
suite. For confirmed product bugs, link an issue in the affected
`test.fixme`, with reproduction, browser, expected and actual behavior,
and the artifact. Keep the original assertion for re-enabling the case.

## Known product failures

None at the moment. List each one here with its issue and what still runs.

## Manual review before release

- Compare screenshots for hierarchy, clipping and layout changes. Automated
  screenshots are evidence for review without a pixel baseline.
- Exercise screen-reader announcements, keyboard-only navigation and focus
  visibility, zoom/reflow at 200% and 400%, reduced motion, and real touch
  on iOS Safari and Android Chrome. Axe cannot establish WCAG conformance.
- Check secure cookies and production CSP behind the TLS reverse proxy.
  The private Compose network uses HTTP and KyUI's HTTP cookie/CSP mode.
- Exercise SSO and connection-scoped permissions with a test identity
  provider, and review credential copy behavior and clipboard cleanup
  manually without capturing secrets.

## References

- [Playwright best practices](https://playwright.dev/docs/best-practices)
- [Playwright accessibility testing](https://playwright.dev/docs/accessibility-testing)
- [Playwright trace and screenshots](https://playwright.dev/docs/test-use-options)
- [Awesome Copilot webapp-testing skill](https://github.com/github/awesome-copilot/tree/main/skills/webapp-testing)
