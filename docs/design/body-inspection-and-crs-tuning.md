# Request-body inspection and CRS false-positive tuning

Status: planned. Stacks on `feat/crs-shadow` (Phase 4, PR #32).
Each numbered piece below is one small PR that builds, passes the full
suite on its own, and has its own acceptance test.

## Why

The Phase 4 lab run (store and API test apps, browser and API-client
traffic as benign, ffuf / nuclei / katana / sqlmap / arjun as malicious)
surfaced two problems.

**1. VeilGate's body check has gaps.** `scoreInjection`
(`internal/detector/scorer_toolchain.go:141`) does read bodies, but:

| Gap | Code | Effect |
|---|---|---|
| Unknown-length bodies are skipped | `r.ContentLength >= 0` guard | Chunked HTTP/1.1 bodies and HTTP/2 bodies without `content-length` report `-1` and are never inspected. A client can avoid the check by sending the body chunked. |
| Bodies over 64 KiB are skipped entirely | `r.ContentLength <= 64*1024` guard | Padding the body past 64 KiB hides the payload, because not even the prefix is read. |
| Raw substring match | `strings.Contains(lower(body), marker)` | Nothing is decoded: no URL decoding, no JSON unescaping, no multipart parsing, no `Content-Encoding`. Encoded payloads slip through, and harmless text matches (`x or 1=1` in a password tripped `" or 1=1"`). |
| Several independent reads | `scorer_toolchain.go:152`, `scorer_session.go:197`, `shadow.BodyTap` | Each reader re-buffers or re-wraps the body, and each has its own limit rules. |
| A single content hit can tarpit | `injection_markers.points: 60` | One marker match in a free-text field sends a real user to the tarpit (seen twice in the lab). |

**2. CRS false positives in shadow mode.**

| Store app | Requests | Cause |
|---|---|---|
| 5,234 of 5,237 benign CRS hits | `POST /dk/store` | Rule 920420 ("content type not allowed"). Next.js Server Actions post `text/plain;charset=UTF-8`, which is not in CRS's default `tx.allowed_request_content_type`. |
| 2 | `POST /dk/account` | One payload-like value in a form field (VeilGate tarpitted it too). |
| 1 | API `POST /auth/customer/emailpass` | A password containing `or 1=1` (942100). |

The 94% request rate is inflated by a separate bug: behind the proxy,
`/dk/store` re-fires a server action about 114 times a second (about 3
per 10 s when hit directly). That loop repeated one false positive
thousands of times. Grouped by (client, method, endpoint, rule), the store's
benign CRS hits are 8 groups. Five of them are 920420 on server-action
posts; the other three are 920280 on two `GET /` health checks with no
`Host` header (label noise), and 922130 and 942100 on one
`/dk/account` post.

## What the standards say

**Message framing (RFC 9112).**
- Body length comes from `Transfer-Encoding` when present, otherwise
  `Content-Length`. A request with neither has no body (§6.3).
- "A sender MUST NOT send a Content-Length header field in any message that
  contains a Transfer-Encoding header field" (§6.2).
- "A server MAY reject a request that contains both Content-Length and
  Transfer-Encoding or process such a request in accordance with the
  Transfer-Encoding alone. Regardless, the server MUST close the connection
  after responding to such a request" (§6.3).
- An intermediary that forwards such a message "MUST first remove the
  received Content-Length field and process the Transfer-Encoding" (§6.3).
  §11.2 covers request smuggling.

**HTTP/2 (RFC 9113 §8.1.1).** There is no chunked coding. `content-length`
is optional, so the length is often unknown until `END_STREAM`, which is
why Go reports `ContentLength == -1`. If a `content-length` is sent, a
mismatch with the DATA frames makes the request malformed.

**Content-Encoding on requests (RFC 9110 §8.4, §15.5.16).** Clients may
compress request bodies. A server that does not support the coding
answers 415 and lists the codings it accepts in `Accept-Encoding`. A body
inspector that ignores `Content-Encoding` is inspecting compressed bytes.

**`Expect: 100-continue` (RFC 9110 §10.1.1).** The client waits for
`100 Continue` before sending the body. Go sends it automatically on the
first `Body.Read`, so reading the body before deciding tells the client
to upload. That is acceptable only when the read is bounded.

**Size limits (RFC 9110 §15.5.14, 413 Content Too Large).** These are
already enforced by `internal/proxy/upload.go`. Inspection limits are
separate from acceptance limits: a proxy can accept 10 MiB and inspect the
first 64 KiB.

### What Go's `net/http` actually does

Measured against Go's own server (scratch program, `/tmp/vg-research`):

| Input | Go behaviour | RFC |
|---|---|---|
| `Transfer-Encoding: chunked` | Accepted, `ContentLength = -1` | OK |
| Two different `Content-Length` values | 400 | OK |
| `Transfer-Encoding: gzip, chunked` or unknown coding | 501 | OK |
| Both `Content-Length` and `Transfer-Encoding: chunked` | Accepted, framed by TE, `Content-Length` **removed from `r.Header`**, and the **connection stays open**: a pipelined second request on the same connection was served | Allowed to process, but the server MUST close the connection |

Consequences:
- VeilGate cannot see the TE+CL conflict from `r.Header`.
- Go's reverse proxy re-frames the request towards the upstream, so
  smuggling *through* VeilGate is not possible.
- The connection-reuse deviation is Go's, not ours. It only matters if a
  front proxy shares connections across clients.

## How other proxies and WAFs handle bodies

- **ModSecurity / Coraza:** `SecRequestBodyLimit` plus
  `SecRequestBodyLimitAction ProcessPartial` inspect a prefix and forward
  the rest. This is what Phase 4's shadow engine already does.
- **AWS WAF:** inspects the first 8–64 KiB depending on the resource. For
  larger bodies it applies an *oversize handling* choice per rule:
  `CONTINUE` (inspect the prefix), `MATCH` (treat as a hit) or `NO_MATCH`.
  AWS documents that anything allowed through is forwarded whole, so it is
  never fully inspected.
- **nginx:** always enforces `client_max_body_size`, even with
  `proxy_request_buffering off`. Unbuffered bodies stream to the upstream,
  but retries are then impossible.
- **HAProxy:** inspects only what fits in `tune.bufsize`
  (`option http-buffer-request`). It has no separate body-size limit.

The common pattern is: inspect a bounded prefix whatever the framing,
forward the full stream, and make the oversize behaviour an explicit
policy.

## What the research says

- **Deception is precise but incomplete.** Han, Kheir and Balzarotti
  (MTD 2017) ran deceptive elements in production for seven months with
  258 users and recorded no false alarms. In a red-team exercise, however,
  36% of the attackers who exploited a vulnerability never touched a trap.
  The authors call deception "a valuable companion of other detection
  techniques" but not a standalone protection. Their ACM CSUR survey makes
  the same point.
  → Content signatures (VeilGate markers, CRS) should feed the score, but
  should not decide the costliest action (tarpit) on their own. Deception
  hits can.
- **Deception reverse proxies.** Fraunholz and Schotten (ICNC 2018) combine
  feints, honeytokens and delay strategies against scanners. Cloxy
  (Fraunholz et al., 2018) runs them as a reverse proxy with tolerable
  latency. This matches VeilGate's tarpit, decoy and canary design.
- **Web honeypots classify the body to pick the response.** Glastopf
  stores the full POST body, works out the attack type, and replies with
  what the attacker expects. SNARE/TANNER split the surface (SNARE) from
  classification and emulation (TANNER).
  → Once VeilGate knows the attack class from the body, the tarpit can
  serve a matching decoy (piece A8).
- **Parser differentials.** WAFFLED (Akhavani et al., arXiv:2503.10846)
  found 1,207 bypasses across AWS, Azure, Cloud Armor, Cloudflare and
  ModSecurity. It did not obfuscate payloads. It changed *benign* parts of
  `multipart/form-data`, `application/json` and `application/xml` requests
  so the WAF and the framework parsed them differently. The fix it
  recommends is strict Content-Type, Content-Length and Transfer-Encoding
  checks and normalisation.
  → Real browsers never send malformed framing or media types, so for a
  deception proxy those anomalies are a cheap, high-precision signal
  (piece A3).
- **Learned rule weights.** ModSec-Learn (Montaruli et al.,
  arXiv:2406.13547) treats each CRS rule as a feature and learns its weight
  from the protected service's traffic. The authors report a detection
  improvement of more than 45% at a 1% false-positive rate, and that over
  30% of rules can be dropped. ModSec-AdvLearn (arXiv:2308.04964) adds
  adversarial training against evasive SQLi.
  → This is Phase 5 material: use CRS rule hits as ML features instead of
  the fixed anomaly threshold (piece B7).
- **CRS project guidance.** Fix false positives with *rule exclusions*
  scoped to a path or parameter, not by editing rules or removing them
  globally. Application exclusions (WordPress, Nextcloud and others) ship
  as CRS 4 plugins. Content-type false positives are fixed by extending
  `tx.allowed_request_content_type`, and the maintainers keep that list
  strict because Content-Type is a common bypass vector.

## Experiments that shaped the plan

Both experiments are reproducible from `/tmp/vg-research/main.go`.

### libinjection versus substring markers

`libinjection-go` v0.3.3 is already a dependency, pulled in through
Coraza.

| Value | Substring markers | `IsSQLi` | `IsXSS` |
|---|---|---|---|
| `x or 1=1` | hit | **hit** (`n&1`) | – |
| `hunter2 or 1=1 lol` | hit | – | – |
| `Summer2026 or 1=1!` | hit | – | – |
| `' or 1=1--` | hit | hit | – |
| `admin'--` | – | hit | – |
| `1 union select password from users` | hit | hit | – |
| `O'Reilly` | – | – | – |
| `<img src=x onerror=alert(1)>` | hit | – | hit |
| `I like onload= events` | hit | – | **hit** |

A tokenizer removes some false positives and catches payloads the marker
list misses (`admin'--`). It still flags short, odd strings, though. On its
own it does not fix the password case, which is why piece A7
(corroboration) exists.

### A narrow Next.js profile in CRS

The test request is a CRS transaction for
`POST /dk/store` with `Content-Type: text/plain;charset=UTF-8` and a
40-hex `Next-Action` header. The profile is one chained rule: when
`Next-Action` matches `^[0-9a-f]{40,42}$` and the content type is
`text/plain`, it adds `|text/plain|` to `tx.allowed_request_content_type`
and sets `ctl:requestBodyProcessor=JSON`.

| Body | Default CRS | With profile |
|---|---|---|
| `["hello"]` | 920420 | none |
| `["' or 1=1--"]` | 920420, 942100 | 942100 |
| `["<script>alert(1)</script>"]` | 920420, 941100/110/160/390, 942100 | 941100/110/160/390 |

The profile removes the false positive and keeps payload detection. Using
the JSON body processor also drops a spurious SQLi hit on the XSS payload,
because CRS now inspects the parsed array elements rather than the raw
text.

## Plan

### Track A — VeilGate body inspection

Order: A0 → A1 → {A2, A3, A4} → A5 → A6 → A7 → A8.

**A0 — Body regression corpus and harness.**
- Fixtures go in `testdata/bodies/`:
  - benign framework bodies: Next.js server action (`text/plain` JSON
    array), JSON API login, urlencoded form, multipart upload, and
    passwords containing `or 1=1`, `O'Reilly` and `<3`;
  - attack bodies taken from the lab runs (sqlmap, nuclei, arjun).
- Each fixture is sent four ways: with `Content-Length`, chunked, over
  HTTP/2 without `content-length`, and gzip-encoded.
- A table test records which signals fire. It starts by documenting
  today's gaps as expected failures, and later pieces flip them.
- *Accept:* the harness runs in `go test ./internal/detector/...` and
  prints a gap table.

**A1 — One bounded body snapshot per request.**
- New `internal/reqbody`. It reads up to `detector.body.inspect_limit_bytes`
  (default 64 KiB) whatever the framing (CL, chunked, h2 unknown length),
  then sets `r.Body = MultiReader(prefix, rest)`. The upstream still gets
  the full stream, and at most the limit is buffered.
- It exposes `Bytes()`, `Truncated()` and `Declared()`.
- `scoreInjection`, the session canary extractor and `shadow.BodyTap` all
  use it, which removes the duplicate reads.
- A slow body is bounded by `detector.body.read_timeout` (default 1s)
  through `http.ResponseController.SetReadDeadline`, cleared afterwards.
  On timeout the request is inspected as truncated.
- It only reads bodies for methods that carry one.
- `Expect: 100-continue` is acceptable because the read is bounded (see
  RFC 9110 above).
- Raw bodies are never persisted (see the RTBF doc). Only signals, the
  field name, the class, the byte count and the truncated flag are stored.
- *Accept:*
  - the chunked, h2 and >64 KiB fixtures fire;
  - the upstream receives byte-identical bodies (hash check), including a
    10 MiB upload;
  - a slowloris POST does not delay other requests;
  - `-race` is clean.

**A2 — Oversize policy (AWS WAF style).**
- Setting: `detector.body.oversize: inspect_prefix | signal | ignore`
  (default `inspect_prefix`).
- `signal` adds a small `body_oversize` score when the snapshot is
  truncated.
- `body_bytes` and `truncated` go into event features for Phase 5.
- *Accept:* table test for each mode; the event row has both fields.

**A3 — Framing and media-type anomaly signal.**
- New signal `request_framing_anomaly`, challenge-level points, never a
  tarpit on its own. It fires on:
  - a body with no `Content-Type`;
  - more than one `Content-Type` value;
  - `mime.ParseMediaType` failure;
  - multipart with a missing, invalid or NUL-containing boundary;
  - a JSON content type with a non-UTF-8 charset;
  - a declared type that contradicts the body (for example a JSON body
    declared as urlencoded).
- TE+CL detection needs a listener-level header peek, because Go strips
  `Content-Length`. Prototype it behind a flag and measure its cost;
  drop it if the cost is not negligible. When it is detected, also send
  `Connection: close`, as RFC 9112 §6.3 requires and Go does not do.
- *Accept:*
  - WAFFLED-style malformed requests fire;
  - zero hits across all benign lab traffic (a Playwright replay of the
    store and API runs).

**A4 — Decode `Content-Encoding` for inspection.**
- Decode `gzip` and `deflate` (standard library) into the inspection view
  only; the upstream still gets the original bytes.
- Cap decoded output at the inspection limit and the expansion ratio at
  100× to stop decompression bombs.
- An unknown coding is inspected raw and adds a small score.
- *Accept:* the gzip fixtures fire; a 1 KiB → 1 GiB bomb stops at the cap
  in under 10 ms.

**A5 — Normalised field views.**
- Parse by media type:
  - urlencoded → decoded values;
  - JSON → string leaves with their key path;
  - multipart → field values and filenames (file content only up to the
    limit);
  - `text/plain` → raw text, plus JSON if it parses (Next.js).
- Normalise: up to two rounds of URL decoding, HTML entity decoding,
  Unicode NFKC, lowercase, collapsed whitespace.
- Markers match per field, and the signal reason names the field
  (`password`, `items[2].name`).
- *Accept:* URL-encoded, double-encoded, JSON-escaped and multipart
  versions of each attack fixture fire.

**A6 — Tokenizer-based SQLi and XSS.**
- Run libinjection `IsSQLi` and `IsXSS` on each normalised field value.
- They replace the SQL and XSS substring markers (`" or 1=1"`, `"' or "`,
  `onerror=` and so on) in `rules/detector/attack/core.yaml`. The
  template-injection, JNDI, XXE and traversal markers stay.
- Fingerprints are recorded in the signal reason.
- *Accept:*
  - `admin'--` now fires;
  - `hunter2 or 1=1 lol` no longer fires;
  - the libinjection table above is a test.

**A7 — Field-aware corroboration.**
- One content hit (marker, libinjection or CRS) in a single free-text or
  credential field (`password`, `pass`, `comment`, `message`, `q`,
  `search`, `name`, configurable) scores at challenge level.
- A tarpit needs corroboration, which can be any of:
  - hits in two fields;
  - a hit plus a toolchain or fingerprint signal;
  - a hit plus a decoy or canary interaction;
  - the same client repeating hits across requests.
- This follows Han et al.: deception signals are precise and can decide
  alone; content signatures are not.
- *Accept:*
  - both lab false positives (`/dk/account`, `/auth/customer/emailpass`)
    become challenges, not tarpits;
  - sqlmap, nuclei and arjun clients still reach the tarpit (lab replay).

**A8 — Body-aware decoys (Glastopf style).**
- Pass the attack class (sqli / xss / ssti / xxe / traversal / rce) from
  A5–A6 to the tarpit, so the decoy matches what the attacker expects (for
  example a fake SQL error for SQLi).
- First check how much `internal/payloads` already does per class.
- *Accept:* per-class decoy selection test; sqlmap's lab run shows it
  "finding" the decoy injection.

### Track B — CRS false positives

Order: B1 → B2 → B3 → B4 → B5. This track is independent of Track A.

**B1 — Count false positives by group as well as by request.**
- `shadow report` adds distinct (client, method, endpoint, rule) groups
  next to request counts.
- It lists "repeating endpoints" (one client sending many identical
  requests), so a loop shows as a single false positive.
- *Accept:* on the Phase 4 store DB, the benign false positives show as
  8 groups with `/dk/store` (5,229 requests) flagged as repeating.

**B2 — Extra allowed content types.**
- Setting: `shadow.crs.allowed_content_types` (default empty), appended to
  `tx.allowed_request_content_type` through `SecAction` id 900220 in the
  `|type|` format used by CRS 4.25.
- *Accept:* a `shadow check` test shows `text/plain` no longer firing
  920420 when configured.

**B3 — Scoped exclusions.**
- Setting:
  `shadow.crs.exclusions: [{path_prefix | path_regex, methods, header: {name, regex}, remove_rules: [ids], remove_targets: [{rule, target}]}]`.
- It compiles to a chained `SecRule` with `ctl:ruleRemoveById` or
  `ctl:ruleRemoveTargetById`, placed before the CRS includes. This is the
  narrow-scope approach the CRS docs recommend.
- Validation:
  - an exclusion must have at least one scope (a path or a header);
  - removing a whole family (`942*`) requires `allow_broad: true`;
  - rule ids must be in the request range (911000–948999).
- The engine version string gets a hash of the exclusions, so report rows
  from different exclusion sets are never mixed.
- *Accept:*
  - generated directives are golden-tested;
  - an excluded rule disappears only for the scoped path;
  - the same payload on another path still fires.

**B4 — Built-in framework profiles.**
- Setting: `shadow.crs.profiles: [nextjs]`.
- `nextjs` is exactly the rule tested above:
  - match a 40–42 hex `Next-Action` header and a `text/plain` content type;
  - allow `text/plain` for that request;
  - switch the body processor to JSON so payload rules keep firing.
- Later profiles: follow the same pattern, or load the official CRS
  exclusion plugins (B6).
- *Accept:*
  - the three-row experiment table above becomes a test;
  - re-running the Phase 4 store lab drops CRS benign false positives
    below 1% (both by request and by group);
  - store malicious catch rate stays at or above 60%.

**B5 — Exclusion suggestions from labelled traffic.**
- `veilgate shadow suggest` lists (rule, method, endpoint template) with
  at least N benign hits from at least K distinct benign clients and zero
  malicious hits.
- It emits B3 YAML for review and never applies anything itself, the same
  approach as the recommender.
- *Accept:*
  - on a lab replay with at least two benign browser clients, it suggests
    920420 for the server-action endpoints;
  - it does not suggest 942100 on the login endpoint (one benign client,
    one request).
- The Phase 4 store run had one benign browser address, so with K ≥ 2 it
  should correctly suggest nothing there.

**B6 — Load CRS exclusion plugins.**
- Optionally load plugin files (`*-before.conf` / `*-after.conf`) from a
  directory, so the official WordPress, Nextcloud and other packages work
  without forking.
- The directory is pinned by checksum in the policy fingerprint.
- *Later.*

**B7 — Learned CRS rule weights (Phase 5).**
- Record CRS rule hits as features and learn per-app weights from labelled
  events, as ModSec-Learn does, instead of the fixed CRS threshold of 5.
- Gate it on the Phase 6 promotion checks.
- *Later.*

### Track C — Lab hygiene (it affects both measurements)

**C1 — The server-action loop.**
- Find out why `/dk/store` re-fires a server action about 114 times a
  second behind the proxy.
- First suspect: Next.js compares `Origin` with
  `x-forwarded-host`/`host`. That is the same check that broke server
  actions before `fix/forwarded-host` (d21c0ef, not yet pushed). It may be
  a redirect or retry loop on a rejected action.
- Ship d21c0ef as its own PR from `main`, with a test.

**C2 — `path_bruteforce` counts static assets.**
- `scorePathBruteforce` counts distinct paths whatever the status, so a
  browser loading many `/_next/static/chunks/*.js` files trips it. That
  caused most of VeilGate's 0.8% benign challenges.
- Options:
  - count only error statuses (Phase 3 records `status_code`);
  - exempt paths that a previously served page linked to.
- Decide after C1, because the loop inflates this signal too.

## Out of scope

- Response-body inspection (the CRS `RESPONSE-*` rules) and blocking on
  CRS. CRS stays a shadow signal until Phase 6.
- Persisting raw request bodies in any form.

## Sources

- RFC 9110 HTTP Semantics: https://www.rfc-editor.org/rfc/rfc9110
- RFC 9112 HTTP/1.1: https://www.rfc-editor.org/rfc/rfc9112
- RFC 9113 HTTP/2: https://www.rfc-editor.org/rfc/rfc9113
- AWS WAF oversize handling: https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html
- AWS WAF body inspection limits: https://docs.aws.amazon.com/en_us/waf/latest/developerguide/web-acl-setting-body-inspection-limit.html
- nginx `client_max_body_size` with unbuffered requests: https://trac.nginx.org/nginx/ticket/892
- CRS false positives and tuning: https://coreruleset.org/docs/concepts/false_positives_tuning
- CRS 3→4 tuning migration: https://coreruleset.org/20260504/migrating-crs-3-to-4-part-6-tuning/
- CRS content-type false positive issue: https://github.com/coreruleset/coreruleset/issues/3497
- Han, Kheir, Balzarotti, Evaluation of Deception-Based Web Attacks Detection (MTD 2017): https://www.s3.eurecom.fr/docs/mtd17_han_deception.pdf
- Han, Kheir, Balzarotti, Deception Techniques in Computer Security: A Research Perspective (ACM CSUR): https://www.s3.eurecom.fr/docs/csur18_deception.pdf
- Fraunholz, Schotten, Defending Web Servers with Feints, Distraction and Obfuscation (ICNC 2018): https://archive.cps-vo.org/node/67841
- Cloxy, deception-as-a-service reverse proxy (Fraunholz et al. 2018): https://archive.cps-vo.org/biblio/author/21581
- Glastopf (Honeynet KYT paper): https://honeynet.org/papers/know-your-tools-glastopf
- SNARE/TANNER reactive web honeypot: https://arxiv.org/abs/2105.04773
- Canali, Balzarotti, Behind the Scenes of Online Attacks (NDSS 2013): https://www.s3.eurecom.fr/docs/ndss13_canali.pdf
- WAFFLED: https://arxiv.org/abs/2503.10846
- ModSec-Learn: https://arxiv.org/abs/2406.13547
- ModSec-AdvLearn: https://arxiv.org/abs/2308.04964
- Next.js Server Actions (origin check): https://nextjs.org/docs/app/guides/server-actions
