# How to measure detection with labelled events

> **Goal:** Know how many attacking requests VeilGate diverted and how
> many legitimate ones it challenged, per tool and per policy, from the
> events database alone.

Since v1.3.0 (schema v7) every recorded event carries what was decided
and under which policy, and events can be labelled with ground truth.
`veilgate labels` imports labels and computes the numbers.

**On this page:**

1. [What is recorded](#what-is-recorded)
2. [Labels and where they come from](#labels-and-where-they-come-from)
3. [Step 1 — label a lab run](#step-1--label-a-lab-run)
4. [Step 2 — read the report](#step-2--read-the-report)
5. [Step 3 — correct labels by hand](#step-3--correct-labels-by-hand)
6. [Step 4 — export the dataset](#step-4--export-the-dataset)
7. [Comparing policies](#comparing-policies)
8. [Comparing with a shadow engine](#comparing-with-a-shadow-engine)

## What is recorded

Each event row gains five columns, written once when the request is
decided. Events recorded before v7 keep `NULL` in all of them.

| Column | Meaning |
|---|---|
| `request_id` | 128-bit random id. Also on the `request` log line (`request_id`) and the trace span (`veilgate.request_id`), so an event can be joined to its log line and trace. Never sent to the client. |
| `status_code` | Status the client received (upstream, challenge or tarpit). `NULL` for WebSocket upgrades, which hijack the connection. |
| `rule_score` | Points from every signal except `ml_agent_score`, capped at 100: what the request would have scored with ML off. |
| `ml_points` | Points from `ml_agent_score`. |
| `policy_version` | Foreign key to `policy_versions`: a 16-hex digest of the build, `mode`, both thresholds and a SHA-256 of the rules directory. |

The event is written after the response, so `status_code` is known; its
`ts` is still the decision time.

`policy_versions` gets a row the first time an event uses a policy. The
version changes when the rules directory content, the mode, a threshold
or the build changes, and stays the same across restarts otherwise.
The rules fingerprint skips `.git` and other dot-files, `*.tmp` files and
the recommender's `signal_suggestions.yaml` report, which VeilGate writes
itself. ML state (learned-rule seeds, the online model) is not part of
the policy version; model versions arrive in Phase 5 of the
[roadmap](../design/learned-rules-and-ml-roadmap.md).

```bash
veilgate labels policies
```

## Labels and where they come from

A label says whether the client behind an event should have been
diverted: `malicious` (should be challenged or tarpitted) or `benign`
(should reach the upstream). Labels are grouped in **batches**; each
batch has one provenance:

| Provenance | Source | Command |
|---|---|---|
| `operator` | A person reviewed the events | `labels add` |
| `lab` | A controlled run where each client IP is one known tool or browser | `labels import-lab` |
| `verified_bot` | The `verified_crawler` signal fired (published crawler range or forward-confirmed rDNS) | `labels derive -from verified_bot` |
| `weak_rule` | Rule score alone: `rule_score >= tarpit threshold` is malicious, an event with no signals is benign | `labels derive -from weak_rule` |

ML points never produce a label. `weak_rule` labels grade the rules
against themselves, so the report ignores them; they exist as training
data for Phase 5.

When an event has several labels, the report and export use one: operator
over lab over verified_bot, and within a provenance the newest batch.
That choice is the `event_truth` view, so any SQL client gets the same
answer.

Deleting a batch deletes its labels. Deleting an event — retention
(`persist.retention_days`), the row cap, or `veilgate forget` — deletes
the labels on it.

## Step 1 — label a lab run

A lab clients file lists one client per line, tab-separated:

```
# ip           actor              [label]
203.0.113.11	ffuf
203.0.113.13	nuclei
127.0.0.1	browser/loopback
10.0.0.40	partner-monitor	benign
```

Actors whose name starts with `browser` or `human` default to `benign`;
everything else defaults to `malicious`. A third column overrides that.

```bash
veilgate labels import-lab -clients clients.tsv -name store-2026-12-16 \
  -since 2026-12-16T09:00:00Z -until 2026-12-16T11:00:00Z
```

`-since`/`-until` limit labelling to the run's time window, which matters
when the same IP (often `127.0.0.1`) also sent traffic outside the run.
Re-importing the same name fails unless you pass `-replace`. The file's
SHA-256 is stored on the batch.

Use `-db path` to work on a copy of another instance's database instead
of the one in your config:

```bash
veilgate labels import-lab -db ./store-fix.db -clients clients.tsv -name run1
```

## Step 2 — read the report

```bash
veilgate labels report
```

```
     ACTOR      LABEL   REQ  PASSED%  CHAL  TARP  1ST CHAL  1ST TARP  SEC TO TARP  PEAK  PEAK RULE
  browser     benign       3     33.3     2     0         2         -            -    35         35
   nuclei  malicious    9920      0.0    11  9909         1         1          0.0   100        100

labelled 9923, unlabelled 0
malicious: 9920 diverted, 0 passed   recall 100.0%
benign:    2 diverted, 1 passed   false-positive rate 66.7%
policies:  3c969d913220eec5
```

- `PASSED%` counts `real` and `observe` decisions.
- `1ST CHAL` / `1ST TARP` are the n-th labelled request from that actor
  that was first diverted.
- `SEC TO TARP` is seconds from the actor's first labelled request to its
  first tarpit.
- `PEAK RULE` is the highest `rule_score`; compare it with `PEAK` to see
  whether ML points were needed to cross a threshold.
- Recall and false-positive rate are per request: a malicious event is
  caught when it was challenged or tarpitted.
- Ordering and `-since`/`-until` use SQLite's `julianday()`, which
  resolves to about a millisecond: two requests from one actor decided
  within the same millisecond may be numbered in insertion order.

`-json` prints the same data for scripts. The SQL is in
`internal/persist/eval.go` (`evalReportSQL`).

## Step 3 — correct labels by hand

Operator labels win over every other provenance.

```bash
# a request the lab file got wrong
veilgate labels add -event 4812 -label benign -name review-2026-12-16 -actor "health check"

# everything from one client in a window
veilgate labels add -client 198.51.100.7 -label malicious -name review-2026-12-16b \
  -since 2026-12-16T10:00:00Z -note "credential stuffing, ticket SEC-41"
```

Each `labels` command that changes data writes an audit entry
(`labels.import-lab`, `labels.add`, `labels.derive`, `labels.delete`).

```bash
veilgate labels batches
veilgate labels delete -provenance operator -name review-2026-12-16
```

## Step 4 — export the dataset

```bash
veilgate labels export -out labelled.jsonl          # event_truth labels only
veilgate labels export -out labelled.jsonl -weak    # plus weak_rule-only events
```

One JSON object per event, with the request fields, the decision columns,
the signal names, and the label, actor, provenance and confidence. The
file is created with mode `0600`: it contains client IPs, paths and user
agents.

## Comparing policies

Every event names its policy, so a before/after comparison on one
instance is a query:

```sql
SELECT e.policy_version, et.label,
       COUNT(*) AS requests,
       SUM(e.decision IN ('challenge','tarpit')) AS diverted
FROM events e JOIN event_truth et ON et.event_id = e.id
GROUP BY 1, 2 ORDER BY 1, 2;
```

To compare builds run on separate instances (a lab's "base" and "fix"
builds, for example), run `labels report -db` against each database.

## Comparing with a shadow engine

With [`shadow.crs.enabled`](../config/shadow.md), every event also has a
verdict from the OWASP Core Rule Set that never affected routing.

```bash
veilgate shadow report
```

```
engine crs (crs/v4.25.0 coraza/v3.8.1 pl1 t5)
  events 20108: evaluated 20108, skipped 0, errors 0, no verdict 0
  would block 14011; body partial or unread 440; eval p50 1.916ms p99 7.981ms
               LABELLED  ENGINE WOULD BLOCK  VEILGATE DIVERTED  ENGINE RATE  VEILGATE RATE
    malicious     14548                8774              14529        60.3%          99.9%
       benign      5559                5237                 42        94.2%           0.8%
  benign endpoints (method+path) the engine would block: 6 of 55
  malicious requests the engine would block but VeilGate passed: 10
  rules matched on benign events (false-positive sources): 920420×5234  920280×2  922130×1  942100×1
```

- The rates use only `evaluated` verdicts on labelled events
  (`event_truth`).
- "Benign endpoints" counts distinct method + path pairs, so one chatty
  endpoint cannot hide that the problem is a single route.
- "Would block but VeilGate passed" is what the engine would add if it
  were allowed to divert: the number to weigh against its false positives.
- The rule list tells you which CRS rules to exclude or tune for your
  application before any engine points are considered.

The example above is from the lab storefront (a Next.js shop). Rule
920420 ("request content type is not allowed by policy") fires on every
Next.js Server Action, which posts `text/plain`, so CRS at its defaults
would block that application's add-to-cart and checkout calls.
