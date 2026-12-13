# VeilGate Bug & Vulnerability Board

Every confirmed bug and vulnerability, with its severity, its reporter and
where it is in its lifecycle. To report a vulnerability, follow
[SECURITY.md](SECURITY.md); please don't file security details in a public
issue.

Times are UTC.

## Board

| ID | Title | Type | Severity | Affected | Reported | Triaged | Fixed | Released in | Status | Reporter |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [VG-2026-001](#vg-2026-001) | Admin REST API ignored the forced first-login password change | Vulnerability | **High** | 1.1.6 – 1.1.8 | 2026-12-12 07:48 | 2026-12-13 12:03 | 2026-12-13 | 1.1.9 | Released | [kta1kri](https://github.com/kta1kri) |
| [VG-2026-002](#vg-2026-002) | Proxy dropped every request when `challenge.yaml` was missing | Bug (availability) | Low | 1.0.0 – 1.1.8 | 2026-12-12 07:48 | 2026-12-13 12:03 | 2026-12-13 | 1.1.9 | Released | [kta1kri](https://github.com/kta1kri) |
| [VG-2026-003](#vg-2026-003) | Request path with invalid UTF-8 crashed the request handler | Vulnerability | Low | 1.1.4 – 1.1.8 | 2026-12-12 07:48 | 2026-12-13 12:03 | 2026-12-13 | 1.1.9 | Released | [kta1kri](https://github.com/kta1kri) |
| [VG-2026-004](#vg-2026-004) | Unbounded metrics label growth from request paths | Vulnerability | Medium | 1.1.4 – 1.1.8 | 2026-12-13 12:03 | 2026-12-13 12:03 | 2026-12-13 | 1.1.9 | Released | Found by the maintainer while triaging VG-2026-003 |

## Lifecycle

Each entry moves through these states. The board row and the dates are
updated at every step.

| State | Meaning | Date recorded |
| --- | --- | --- |
| **Reported** | Received privately (advisory or mail). | Reported |
| **Triaged** | Reproduced or ruled out; type and severity assigned. | Triaged |
| **Confirmed** | True positive; fix planned. | Triaged |
| **Fix in progress** | Patch being written and tested privately. | — |
| **Fixed, release pending** | Fix and regression tests merged privately; not yet released. | Fixed |
| **Released** | Fixed version published. | Released in |
| **Disclosed** | Security advisory published with credit. | Advisory |

Closed without a fix: **Not a bug**, **Duplicate** (link the original),
**Won't fix** (with the reason). These keep their row so the reporter is
still credited for the report.

## Severity

Severity follows CVSS 3.1 base scores, adjusted for how VeilGate is deployed.

| Severity | CVSS 3.1 | Typical example |
| --- | --- | --- |
| Critical | 9.0 – 10.0 | Unauthenticated takeover of the admin or of the protected site. |
| High | 7.0 – 8.9 | Secret disclosure or admin takeover that needs local or limited access. |
| Medium | 4.0 – 6.9 | Unauthenticated resource exhaustion; detection bypass. |
| Low | 0.1 – 3.9 | Crash of a single request; failure that needs operator misconfiguration. |

## Entries

### VG-2026-001

**Admin REST API ignored the forced first-login password change**

- **Type:** Vulnerability · **Severity:** High (CVSS 3.1 7.7,
  `AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`), rated for the installer's default of
  binding the admin UI to loopback. An admin port reachable from other hosts
  raises the impact, so keep it on loopback or behind an authenticated proxy.
- **Affected:** 1.1.6 – 1.1.8 (`veilgate-admin`). **Fixed in:** 1.1.9.
- **Reported:** 2026-12-12 07:48 · **Triaged:** 2026-12-13 12:03 ·
  **Fixed:** 2026-12-13 · **Status:** Released in 1.1.9 (2026-12-13).
- **Reporter:** [kta1kri](https://github.com/kta1kri).
- **Impact:** A fresh admin DB was seeded with a well-known password. The UI
  forced a password change, but the `/api/v1/*` routes did not, so the
  default login could read the full config (including the challenge signing
  secret) and write rule files. A written `challenge.yaml` could point the
  challenge start page at any route of the protected site. The admin binary
  listened on all interfaces by default.
- **Fix:** random one-time first-run password printed to the server log; the
  API enforces the same password-change gate as the UI and gains
  `POST /api/v1/auth/password`; secrets are redacted from the config API;
  `veilgate-admin` listens on `127.0.0.1:8888` by default; rule saves must be
  valid YAML; challenge paths must stay under `/_g/`.
- **Advisory:** pending.

### VG-2026-002

**Proxy dropped every request when `challenge.yaml` was missing**

- **Type:** Bug (availability) · **Severity:** Low (needs a missing or
  unparseable `challenge.yaml` at startup; not remotely triggerable).
- **Affected:** 1.0.0 – 1.1.8. **Fixed in:** 1.1.9.
- **Reported:** 2026-12-12 07:48 · **Triaged:** 2026-12-13 12:03 ·
  **Fixed:** 2026-12-13 · **Status:** Released in 1.1.9 (2026-12-13).
- **Reporter:** [kta1kri](https://github.com/kta1kri).
- **Impact:** With an empty rules directory the start-page check
  dereferenced nil rules, so every request got an empty reply instead of the
  documented "zero detection signals" behaviour.
- **Fix:** fall back to built-in challenge defaults with a warning; the
  challenge handler is nil-safe.

### VG-2026-003

**Request path with invalid UTF-8 crashed the request handler**

- **Type:** Vulnerability · **Severity:** Low (unauthenticated; drops only
  the sender's own request and writes a stack trace to the log).
- **Affected:** 1.1.4 – 1.1.8. **Fixed in:** 1.1.9.
- **Reported:** 2026-12-12 07:48 · **Triaged:** 2026-12-13 12:03 ·
  **Fixed:** 2026-12-13 · **Status:** Released in 1.1.9 (2026-12-13).
- **Reporter:** [kta1kri](https://github.com/kta1kri).
- **Fix:** invalid UTF-8 is replaced before the path is used as a metrics
  label.

### VG-2026-004

**Unbounded metrics label growth from request paths**

- **Type:** Vulnerability · **Severity:** Medium (unauthenticated memory
  growth).
- **Affected:** 1.1.4 – 1.1.8. **Fixed in:** 1.1.9.
- **Found:** 2026-12-13 12:03, by the maintainer while triaging VG-2026-003 ·
  **Fixed:** 2026-12-13 · **Status:** Released in 1.1.9 (2026-12-13).
- **Impact:** every distinct request path created new endpoint metric series.
- **Fix:** path buckets are capped at 1,000; further new paths are counted
  under `{other}`.

## Adding an entry

Copy this row and section, and update them at every lifecycle step:

```markdown
| [VG-YYYY-NNN](#vg-yyyy-nnn) | Title | Vulnerability / Bug | Severity | Affected | Reported | Triaged | Fixed | Released in | Status | [name](link) |
```
