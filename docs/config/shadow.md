# `shadow:`

> **File:** `/etc/veilgate/veilgate.yaml`
> **Section:** `shadow:`
> **Reload:** restart required.

Shadow engines look at a copy of each request **after** VeilGate has
answered it and record what they would have done. They add no points
and never challenge or tarpit. Evaluation runs on worker goroutines; the
request path only copies the headers and the body prefix it reads (in the
CR-1 lab run, p50 latency rose from about 5.5–6.0 ms to 6.4 ms at
concurrency 8, with overlapping p99). Their verdicts are
stored next to the event so you can measure an engine against labelled
traffic before deciding whether it should ever influence routing.

The one engine today is the [OWASP Core Rule Set](https://coreruleset.org)
(CRS 4, request rules only) running in [Coraza](https://coraza.io) in
detection-only mode. Both are Apache-2.0 and are compiled into the binary;
the rule set is embedded, so no files are needed.

Shadow evaluation needs `persist.enabled: true`. Without it VeilGate logs a
warning and leaves the engine off.

**On this page:**

- [`crs.enabled`](#crsenabled)
- [`crs.paranoia_level`](#crsparanoia_level)
- [`crs.anomaly_threshold`](#crsanomaly_threshold)
- [`crs.body_limit_bytes`](#crsbody_limit_bytes)
- [`crs.workers` and `crs.queue_size`](#crsworkers-and-crsqueue_size)
- [What the engine sees](#what-the-engine-sees)
- [Stored data](#stored-data)
- [Metrics](#metrics)
- [Example](#example)

## Parameters

### `crs.enabled`

| Type | Required | Default |
| --- | --- | --- |
| bool | no | `false` |

Compiles the rule set at startup (about 150 ms) and starts the workers.

### `crs.paranoia_level`

| Type | Required | Default |
| --- | --- | --- |
| int 1–4 | no | `1` |

CRS paranoia level, used for both detection and blocking. Level 1 is the
CRS default and the only level measured so far.

### `crs.anomaly_threshold`

| Type | Required | Default |
| --- | --- | --- |
| int ≥ 1 | no | `5` |

Inbound anomaly score at which CRS would block. With the default, one
critical rule match (5 points) is enough; warnings score 3, notices 2.

### `crs.body_limit_bytes`

| Type | Required | Default |
| --- | --- | --- |
| int 1–1048576 | no | `65536` |

How much of each request body is inspected.

### `crs.workers` and `crs.queue_size`

| Key | Type | Default |
| --- | --- | --- |
| `workers` | int | `2` |
| `queue_size` | int | `1024` |

Evaluation takes about 2 ms per request (8–9 ms at p99 in the lab) on a
worker goroutine. When the queue is full the request is recorded with a
`skipped` verdict instead of waiting, so a traffic spike costs coverage,
not latency. Watch `veilgate_shadow_verdicts_total{outcome="skipped"}`.

Each queued request holds its headers and up to `body_limit_bytes` of
body until a worker takes it, so a full queue can hold roughly
`queue_size × (body_limit_bytes + header size)`: about 70 MiB at the
defaults with 64 KiB bodies, but up to 8 GiB at `queue_size: 8192` and
`body_limit_bytes: 1048576`. Raise one or the other, not both.

## What the engine sees

- The method, the request target exactly as received, the protocol, and
  every request header, with `Host`, `Content-Length` and
  `Transfer-Encoding` restored (Go moves them out of the header map).
- The client address VeilGate resolved (after `trusted_proxies`).
- The body **only as far as something read it**: VeilGate copies the
  first `body_limit_bytes` while the upstream, challenge or tarpit handler
  reads the body, and never reads it itself. Requests VeilGate diverts
  before their body is read are evaluated on headers and URI alone; the
  verdict records `body_truncated`.
- Responses are not inspected (no `RESPONSE-*` rules).
- WebSocket upgrades and gRPC requests are not evaluated.

## Stored data

Schema v8 adds two tables, both deleted with their event (retention,
row cap, `veilgate forget`):

| Table | Contents |
|---|---|
| `shadow_verdicts` | One row per event and engine: `engine`, `engine_version` (e.g. `crs/v4.25.0 coraza/v3.8.1 pl1 t5`), `status` (`evaluated`, `skipped`, `error`), `would_points` (CRS inbound anomaly score), `would_block`, `body_bytes`, `body_truncated`, `duration_us`, `error` |
| `shadow_verdict_rules` | The CRS detection rule ids (911xxx–944xxx) that matched, one row each |

`veilgate shadow report` compares verdicts with VeilGate's own decisions
on labelled events; see
[Measure detection with labelled events](../how-to/evaluate-detection.md#comparing-with-a-shadow-engine).
`veilgate shadow check -uri '/path?q=…' [-method POST -H 'Content-Type: …' -body …]`
evaluates one request offline with the configured settings.

## Metrics

| Metric | Labels |
|---|---|
| `veilgate_shadow_verdicts_total` | `engine`, `outcome` = `would_block`, `pass`, `skipped`, `error` |
| `veilgate_shadow_eval_seconds` | `engine` |

## Example

```yaml
persist:
  enabled: true
  path: "./data/events.db"

shadow:
  crs:
    enabled: true
    paranoia_level: 1
    anomaly_threshold: 5
    body_limit_bytes: 65536
    workers: 2
    queue_size: 1024
```
