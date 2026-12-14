# Test detection accuracy with the live lab

`cmd/detection-lab` runs a real VeilGate binary against a fixture app and
scripted traffic, then checks every routing decision. Use it before changing
the detector or the rule pack, and to compare two binaries or two rule packs.

## Run it

```bash
make lab                                  # this checkout's binary + ./veilgate-rules
make lab LAB_RULES=~/.veilgate/rules      # a different rule pack
make lab LAB_FLAGS="-only H1,A2 -keep"    # selected scenarios, keep the work dir
```

Or with any binary:

```bash
go build -o /tmp/vg/veilgate ./cmd/veilgate
go run ./cmd/detection-lab -veilgate /tmp/vg/veilgate -rules ./veilgate-rules -json /tmp/vg/lab.json
```

The run takes about 12 seconds. It exits with status 1 when any scenario
fails, so it can gate CI or serve as a negative control: run it against an
older binary and expect failures.

## What it does

1. Starts a fixture upstream: a single-page app with assets, a JSON API with
   known routes (everything else is 404), a blog, a health check and form
   endpoints.
2. Writes a config: `mode: auto`, tarpit at 60, challenge at 30, persistence
   on, and `127.0.0.1` as a trusted proxy. Each scenario presents its own
   client IP in `X-Forwarded-For` and its scheme in `X-Forwarded-Proto`.
3. Launches VeilGate and runs all scenarios concurrently.
4. Stops VeilGate with SIGTERM so the event store flushes.
5. Reads `data/events.db` and judges each scenario on its **peak** decision
   and the signals that fired.

## Scenarios

| ID | Traffic | Expectation |
|---|---|---|
| H1 | Chrome, HTTPS, full SPA visit: 46 assets, missing favicon, 10 API calls (`?select=`, apostrophe search), 7 polls | real |
| H2 | Same visit over plain HTTP (no `Sec-Fetch-*`, no brotli) | real |
| H3 | Safari 16.3 (never sends `Sec-Fetch-*`) | real |
| H4 | Four browsers behind one office NAT IP | real |
| H5 | Forum post discussing `<script>`, `../`, `'or'` | real |
| H6 | CMS saves an HTML template (`<!DOCTYPE`) | real |
| H7 | 30 Windows Chrome visitors in a few seconds | real, no `ip_rotation_fleet` |
| P1 | Android app (`okhttp`) with a bearer token | real |
| P2 | Kubernetes probe on `/actuator/health` from a private IP | real |
| B1 | Googlebot from 66.249.66.1 (live reverse DNS) | real |
| B2 | GPTBot reads 12 pages | at most challenge |
| A1 | sqlmap `UNION SELECT` | tarpit |
| A2 | `UNION/**/SELECT` with browser headers | tarpit + `injection_marker` |
| A3 | Double-encoded traversal | tarpit + `injection_marker` |
| A4 | Log4Shell/SSTI in a chunked body | tarpit + `injection_marker` |
| A5 | Log4Shell at the start of a 70 KB body | tarpit + `injection_marker` |
| A6 | ffuf brute force, 60 paths | tarpit |
| A7 | Brute force rotating IPv6 addresses inside one /64 | challenge + `path_bruteforce` |
| A8 | Googlebot UA from a non-Google IP probing secrets | tarpit |
| A9 | Nuclei hits a honeypot | tarpit + `honeypot_hit` |
| A10 | Browser-headed agent reads the bundle, guesses 12 API routes | challenge + `bundle_mining` |
| A11 | `python-requests` reads the bundle, guesses API routes | challenge |
| A12 | Log4Shell after 70 KB of padding | info only: bodies are scanned in their first 64 KB |

B1 requires `verified_bot` when this machine can verify 66.249.66.1 by
forward-confirmed reverse DNS; without DNS it is reported as info only.

A scenario also fails when any of its requests errors or when the number of
events recorded differs from the number of requests it sent, so a run that
silently lost traffic can't pass.

## Adding a scenario

Add an entry in `allScenarios()` with its own client IPs (no other scenario
may use them), the requests it sends, and an `Expect`: `MaxDecision` for
traffic that must get through, `MinDecision` for attacks, and optionally
`WantSignals` / `ForbidSignals`. Keep each new detection change paired with
a scenario that fails on the previous binary.
