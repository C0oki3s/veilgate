# Learned rules in SQLite and the ML roadmap

Status: Phases 1–4 implemented (`feat/learned-rules-db`, `feat/public-feeds`,
`feat/eval-dataset`, `feat/crs-shadow`); Phases 5–6 planned.
Base: `origin/main` at v1.1.9.

## Why

VeilGate's ML layer has two jobs: catch clients that evade the fixed rule
lists, and propose new rules for review. Today both jobs depend on
`rules/learned.yaml`, and that file is the main source of inconsistency.

| Problem | Where | Effect |
|---|---|---|
| Two sources of truth | `ml/miner.go` writes YAML **and** `rule_candidates`; active = union of both | A rule rejected in the DB is re-activated by a stale YAML file; a rule removed from YAML stays in the DB |
| Miner writes into the rules checkout | `writeYAML` → `<rules_dir>/learned.yaml` | The rules git clone becomes dirty, `update-rules` conflicts, and lab traffic (`ua_token=nikto`, `method=GET`) leaks into a file that is shared |
| Reload double-counts seeds | `Bayes.Seed` is additive; every `learned.yaml` reload calls it again | Each hot reload multiplies the prior for every active rule |
| Miner re-mines its own seeds | `Miner.Tick` reads a snapshot that includes seed counts | Community seeds come back as "observed" miner candidates |
| Unbounded priors | A seed uses the raw `support` (one committed candidate has 131,502) | A single promoted rule dwarfs all live observations |
| No history | `status` and `active` overlap; no record of who promoted what | Operator decisions can't be audited or reverted |
| Weak schema | No foreign keys, no CHECK constraints, free-text status | Invalid states are representable |

## Target model

SQLite (the existing `persist` store) is the only runtime source of truth for
learned rules. YAML stays as an **interchange format**: community packs in
`<rules_dir>/learned/**.yaml` are synced *into* the database, and
`veilgate learned export` produces YAML for sharing. Nothing writes YAML at
runtime.

```
 rules repo learned/**.yaml ──sync (checksum)──►┐
 legacy learned.yaml (active only, once) ──────►├─► learned_rules ──► active seeds ──► Bayes seed layer
 miner (observed counts only) ──upsert─────────►┘        ▲    │
 operator: veilgate learned promote/reject/… ────────────┘    └─► learned_rule_history (append-only)
```

## Schema (v5)

All tables live in the existing events database. `PRAGMA foreign_keys=ON` is
set on every connection.

```sql
CREATE TABLE rule_sources (
  id          INTEGER PRIMARY KEY,
  kind        TEXT NOT NULL CHECK (kind IN ('miner','community','operator','legacy_import')),
  name        TEXT NOT NULL,              -- 'miner', 'learned/tools/nikto/path-cgi-bin.yaml', …
  checksum    TEXT,                       -- sha256 of the last synced file (NULL for miner)
  synced_at   TEXT,
  created_at  TEXT NOT NULL,
  UNIQUE (kind, name)
);

CREATE TABLE miner_runs (
  id             INTEGER PRIMARY KEY,
  started_at     TEXT NOT NULL,
  finished_at    TEXT,
  status         TEXT NOT NULL CHECK (status IN ('running','ok','failed')),
  min_support    INTEGER NOT NULL CHECK (min_support >= 0),
  min_posterior  REAL    NOT NULL CHECK (min_posterior BETWEEN 0 AND 1),
  observed_total INTEGER NOT NULL CHECK (observed_total >= 0),
  proposed       INTEGER NOT NULL DEFAULT 0,
  refreshed      INTEGER NOT NULL DEFAULT 0,
  auto_promoted  INTEGER NOT NULL DEFAULT 0,
  error          TEXT
);

CREATE TABLE learned_rules (
  id                INTEGER PRIMARY KEY,
  source_id         INTEGER NOT NULL REFERENCES rule_sources(id) ON DELETE RESTRICT,
  rule_key          TEXT,                 -- community id, e.g. VG-UA-004
  feature           TEXT NOT NULL CHECK (length(feature) > 0),
  bucket            TEXT NOT NULL,
  status            TEXT NOT NULL CHECK (status IN ('proposed','active','rejected','retired')),
  status_set_by     TEXT NOT NULL CHECK (status_set_by IN ('miner','sync','operator')),
  posterior         REAL    NOT NULL CHECK (posterior BETWEEN 0 AND 1),
  support           INTEGER NOT NULL CHECK (support >= 0),
  name TEXT, author TEXT,
  severity          TEXT CHECK (severity IS NULL OR severity IN ('info','low','medium','high','critical')),
  description TEXT, impact TEXT, remediation TEXT,
  first_seen_at     TEXT NOT NULL,
  last_seen_at      TEXT NOT NULL,
  status_changed_at TEXT NOT NULL,
  last_run_id       INTEGER REFERENCES miner_runs(id) ON DELETE SET NULL,
  UNIQUE (source_id, feature, bucket)
);
CREATE UNIQUE INDEX ux_learned_rule_key ON learned_rules(source_id, rule_key) WHERE rule_key IS NOT NULL;
CREATE INDEX idx_learned_status ON learned_rules(status, feature);

CREATE TABLE learned_rule_tags     (rule_id INTEGER NOT NULL REFERENCES learned_rules(id) ON DELETE CASCADE, tag TEXT NOT NULL, PRIMARY KEY (rule_id, tag)) WITHOUT ROWID;
CREATE TABLE learned_rule_refs     (rule_id INTEGER NOT NULL REFERENCES learned_rules(id) ON DELETE CASCADE, url TEXT NOT NULL, PRIMARY KEY (rule_id, url)) WITHOUT ROWID;
CREATE TABLE learned_rule_metadata (rule_id INTEGER NOT NULL REFERENCES learned_rules(id) ON DELETE CASCADE, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (rule_id, key)) WITHOUT ROWID;

CREATE TABLE learned_rule_history (
  id          INTEGER PRIMARY KEY,
  rule_id     INTEGER NOT NULL REFERENCES learned_rules(id) ON DELETE CASCADE,
  ts          TEXT NOT NULL,
  actor       TEXT NOT NULL,             -- 'miner', 'miner:auto', 'sync', 'cli:<user>'
  action      TEXT NOT NULL CHECK (action IN ('proposed','imported','promoted','rejected','retired','reopened')),
  from_status TEXT,
  to_status   TEXT NOT NULL,
  posterior   REAL,
  support     INTEGER,
  run_id      INTEGER REFERENCES miner_runs(id) ON DELETE SET NULL,
  note        TEXT
);
```

### Status lifecycle

```
            promote              reject
 proposed ───────────► active ───────────► rejected
    ▲  │                  │                   │
    │  └──── reject ──────┼───────────────────┤
    │                     ▼                   │
    └──── reopen ──── retired ◄── retire ─────┘
```

* `status_set_by` records who last decided. The miner and the sync never
  override an `operator` decision.
* A community rule that disappears from its pack is `retired` by `sync`; it
  comes back as the pack's state if it reappears.
* Miner rows are never deleted. Rows not refreshed by the latest run are
  visible as stale through `last_run_id`.

### Seeding

* Seeds come from **active** rules only, across all sources.
* Seeds live in a separate Bayes layer that is **replaced**, not added to, on
  every reload or miner tick. Reloading twice gives the same model.
* Seed support is capped (500) so a prior cannot drown live evidence.
* The miner mines **observed** counts only. A seed can never be re-proposed as
  a miner discovery.

### Migration (v4 → v5, one transaction)

1. Existing `rule_candidates` rows move to `learned_rules` under the `miner`
   source: `active=1` → `active` (set by `operator`), `status='rejected'` →
   `rejected`, everything else → `proposed`. The old table is dropped.
2. On first start, active entries of a legacy `<rules_dir>/learned.yaml` are
   imported (once per checksum). Inactive entries are not imported; the miner
   re-proposes them if they still hold. The file is no longer written, and
   `miner.write_path` is ignored with a deprecation warning.

## Phases

Each phase ships as its own PR and minor release, behind the previous one.

### Phase 1 — v1.2.0: learned rules in SQLite *(this PR)*

* Schema v5 with foreign keys, CHECK constraints and history.
* `persist` API: miner runs, miner upsert, pack sync, status transitions,
  listing, history and active seeds.
* Bayes seed layer (replace, cap, excluded from mining).
* Miner writes the database only.
* Startup and hot reload sync community packs into the database.
* `veilgate learned list | show | history | promote | reject | retire | reopen | export`.
* Admin recommender page reads `learned_rules`.
* Acceptance: reloading twice leaves the model unchanged; an operator
  rejection survives miner ticks, pack syncs and restarts; the rules checkout
  stays clean.

### Phase 2 — v1.2.1: public reference data (implemented)

Shipped as described in [verified-bots.md](../config/rules/verified-bots.md).
Two changes from the original plan below: VeilGate had no reverse-DNS
crawler check to put a fast path in front of, so Phase 2 adds crawler
verification itself (published ranges first, optional forward-confirmed
reverse DNS second); and feed provenance gets its own tables
(`public_feeds`, `public_feed_snapshots`, schema v6) instead of a new
`rule_sources.kind`, because feeds do not produce learned rules and
`rule_sources` is the parent of `learned_rules`.

Original plan:


* Rules repo gains generated packs from maintained public sources, each
  with upstream version, licence and checksum:
  * crawler UA patterns from `monperrus/crawler-user-agents` (MIT) → known
    bots and automation UAs;
  * published crawler IP ranges (Google JSON files) → fast path ahead of
    the existing reverse-DNS verification.
* `rule_sources.kind` gains `public_feed`; `update-rules` records the
  provenance.
* Acceptance: the lab benign journeys show no new challenges; verified
  crawler requests skip reverse DNS when the IP is in a published range.

### Phase 3 — v1.3.0: evaluation dataset (implemented)

Shipped as described in [evaluate-detection.md](../how-to/evaluate-detection.md).
Differences from the plan below:

* `policy_version` is a foreign key to a new `policy_versions` table
  (build, mode, thresholds, rules-directory SHA-256) rather than free text.
* Labels hang off `label_batches` (provenance, name, creator, source
  checksum), so a lab import or review session can be replaced or removed
  as a unit; `event_labels` has `event_id` and `batch_id` foreign keys,
  both `ON DELETE CASCADE`. `labeled_by` lives on the batch.
* Labels are `malicious` / `benign`; the tool or person goes in `actor`.
* The `event_truth` view resolves one label per event (operator > lab >
  verified_bot, newest batch first) and leaves out `weak_rule`, which
  grades the rules against themselves.
* `rule_score` is the non-ML score capped at 100; `ml_points` is the
  `ml_agent_score` contribution.
* Acceptance run: `labels import-lab` + `labels report` on copies of the
  range databases (store-base-b, store-fix-b, api-base, api-fix) gave the
  same per-tool requests, passed %, challenges, tarpits, first challenge,
  first tarpit, seconds to tarpit and peak score as `report.py`.

Original plan:

* `events` gains `request_id`, `status_code`, `rule_score`, `ml_points`,
  `policy_version`, recorded once at decision time (not re-extracted).
* New `event_labels` table (`event_id` FK → events ON DELETE CASCADE,
  `label`, `provenance` ∈ lab / operator / verified_bot / weak_rule,
  `labeled_by`, `confidence`). Model-derived signals never produce labels.
* Lab exporter: the range's `clients.tsv` (one IP per tool, real browser
  journeys) becomes ground-truth labels.
* Acceptance: a labelled export from the range reproduces the benchmark
  tables (tool × build) from SQL alone.

### Phase 4 — v1.3.1: OWASP CRS as a shadow signal family (implemented)

Shipped as described in [shadow.md](../config/shadow.md). Differences from
the plan below:

* Evaluation runs on worker goroutines after the response, so it adds no
  request latency; a full queue records a `skipped` verdict.
* Bodies are inspected only as far as the upstream (or challenge/tarpit
  handler) read them, up to `body_limit_bytes`; VeilGate never reads a
  body for the shadow engine.
* `shadow_verdicts` also stores `engine_version`, `status`, `body_bytes`,
  `body_truncated` and `duration_us`; rule ids go in a child table,
  `shadow_verdict_rules`, instead of a list column.
* Measurement (CRS 4.25.0, PL1, threshold 5, lab storefront and Medusa
  API, labelled with `veilgate labels import-lab`):

  | | Benign requests CRS would block | Benign endpoints | Malicious requests CRS would block | VeilGate on the same malicious |
  |---|---|---|---|---|
  | Next.js storefront | 5237 / 5559 (94.2%) | 6 / 55 | 8774 / 14548 (60.3%) | 99.9% |
  | Medusa JSON API | 1 / 39 (2.6%) | 1 / 19 | 243 / 245 (99.2%) | 100% |

  Nearly all storefront false positives are rule 920420 on Next.js
  Server Actions (`text/plain` bodies); one more is a password
  containing `or 1=1` (942100). CRS would have caught 10 malicious
  requests VeilGate passed. No points are assigned to CRS: at its
  defaults it is unusable on this storefront without exclusions.

Original plan:

* Coraza (Go) with CRS at paranoia level 1 evaluates request line, headers
  and bounded bodies.
* New `shadow_verdicts` table (`event_id` FK, `engine`, `would_points`,
  `rule_ids`). No effect on routing.
* Acceptance: false-positive rate on lab benign journeys and the e-commerce
  storefront is measured before any points are assigned.

Follow-up from the Phase 4 lab: request-body inspection gaps and CRS
false-positive tuning are planned as small pieces in
[body-inspection-and-crs-tuning.md](body-inspection-and-crs-tuning.md).
Its piece B7 (learned CRS rule weights) feeds Phase 5.

### Phase 5 — v1.4.0: ML corrections and per-app baseline

* Separate switches: `learn`, `shadow`, `enforce`.
* Weak labels exclude model signals and deception-affected sessions; train
  from `event_labels` where available.
* `model_versions` table (kind, trained_at, dataset checksum, metrics JSON,
  status) with atomic activation and rollback.
* Per-app session anomaly baseline (rate, distinct paths, miss ratio,
  asset-to-page ratio, referer presence) in shadow.
* Corpus seeding becomes a bounded, versioned prior instead of synthetic
  counts.

### Phase 6 — v1.5.0: promotion gates

* Gate: ≥ 5 points of incremental recall at a fixed false-positive budget,
  ≤ 1 ms added p99, zero additional false diversions on the benign set.
* Challenge-only trial first; tarpit escalation keeps independent evidence
  and human approval.
* Embedding/HNSW work is reconsidered only if Phases 3–5 show detections the
  rules miss.

## Public data: what it is for

| Source | Use | Not for |
|---|---|---|
| crawler-user-agents, crawler IP JSON | Lists and verification (Phase 2) | — |
| OWASP CRS via Coraza | Payload signatures, shadow first (Phase 4) | — |
| SecLists, nuclei, dirsearch | Exact-match lists and decoy bait | Synthetic Bayes counts |
| CSIC 2010, bot-log datasets, CIC-IDS2017 | Offline benchmarks only | Production training (synthetic, dated, other sites, flow-level) |
| JA4 database | Possible TLS context | Shipping in a product without confirming the FoxIO licence |
