# Learned rules (`learned_rules` and `rules/learned/`)

Syntax:  community packs in `<rules_dir>/learned/**.yaml`; runtime state in the persist database
Default: no learned rules
Context: ML miner, community rules distribution, `veilgate learned`

Since v1.2.0 the persist database (`persist.path`) is the **only runtime
source of truth** for learned rules. YAML is an interchange format:

| Where | Owner | Role |
| --- | --- | --- |
| `learned_rules` table | VeilGate | Every rule with its source, status, history and the run that last saw it |
| `<rules_dir>/learned/**.yaml` | Community / operator | Pre-reviewed packs, **synced into** the database at startup and on change (once per checksum) |
| `<rules_dir>/learned.yaml` | Legacy (≤ v1.1.9 miner output) | Read once: its `active: true` entries are imported as operator decisions; never written |
| `veilgate learned export` | Operator | Produces a pack from database rules for sharing |

The miner records proposals in the database and **never writes into the rules
directory**, so a rules git checkout stays clean and `update-rules` never
conflicts with miner output.

Learned rules require `persist.enabled: true`. Without persistence the miner
and learned-rule seeding are inactive.

## Data model

```text
rule_sources (kind, name, checksum)          miner | community | operator | legacy_import
   └─< learned_rules (feature, bucket, status, status_set_by, posterior, support, …)
          ├─< learned_rule_tags / learned_rule_refs / learned_rule_metadata
          ├─< learned_rule_history (actor, action, from → to, note, run_id)
          └── last_run_id → miner_runs (thresholds, observed_total, counts, status)
```

Foreign keys are enforced (`PRAGMA foreign_keys=ON`), statuses and severities
are CHECK-constrained, and a source that still owns rules cannot be deleted.
The full schema is in
[`internal/persist/schema.go`](../../../internal/persist/schema.go) and the
design is in
[learned-rules-and-ml-roadmap.md](../../design/learned-rules-and-ml-roadmap.md).

### Lifecycle

| Status | Meaning | Seeds the classifier |
| --- | --- | --- |
| `proposed` | Found by the miner or shipped inactive in a pack; awaiting review | no |
| `active` | Promoted by an operator, a pack, or (if enabled) miner auto-promotion | yes |
| `rejected` | Operator decided it is not agent evidence | no |
| `retired` | Removed from its pack, or retired by an operator | no |

`status_set_by` records who last decided: `miner`, `sync` or `operator`. The
miner and pack syncs never override an `operator` decision:

- A pack-owned rule removed from its pack is retired, and follows the pack
  again if it reappears.
- A rule an operator promoted, rejected or retired keeps that state when
  the pack is edited, when the rule leaves the pack and when it comes back.
- A renamed or moved pack is a new source. Its rules inherit the latest
  operator decision on the same rule (same `id`, or same feature and
  bucket) from another pack, so a rename cannot bring a rejected rule back.

All writers (proxy, `veilgate learned`, `veilgate forget`) take the
database write lock at the start of a transaction, and audit entries are
chained from the `audit_log` head inside that transaction, so running the
CLI against a live proxy is safe.

### Seeding

Active rules form a **seed layer** in the Bayes classifier:

- the layer is **replaced** on every reload, miner pass and sync, never
  added to, so reloading twice leaves the model unchanged;
- one prior per (feature, bucket), even when several sources contain it;
- support is capped at 500 so a prior cannot drown live evidence;
- the miner mines observed counts only, so a seed is never re-proposed.

## Directory layout

```text
~/.veilgate/rules/
└── learned/
    ├── automation/empty-ua.yaml      ← community pack
    ├── tools/nikto/path-cgi-bin.yaml ← community pack
    └── …
```

## Pack example

**`learned/ua_token.yaml`** (community-distributed, pre-reviewed, with full metadata):
```yaml
# Community-reviewed UA token rules — distributed via veilgate update-rules.
candidates:
  # Rule from miner output — observed traffic, posterior + support provided.
  - id: VG-UA-001
    feature: ua_token
    bucket: python-requests
    posterior: 0.98
    support: 312
    active: true
    info:
      name: Python requests library default User-Agent
      author: C0oki3s
      severity: medium
      description: |
        Default User-Agent emitted by the Python `requests` library when no
        custom UA is set (`python-requests/2.x.x`). Heavily used by automated
        scanners, API clients, and LLM agent toolchains. Legitimate browser
        traffic never emits this string.
      impact: |
        Traffic is almost certainly automated. Likely a scanner, scraper, or
        AI agent probing the application. High prior for injection payload
        delivery, credential stuffing, and LLM-assisted reconnaissance.
      remediation: |
        Enable `challenge` or `tarpit` mode with `score_challenge_threshold`
        set to 40 or lower. Combine with the `suspicious_user_agents` detector
        signal for defense-in-depth.
      tags: [ua_token, scanner, python, automation, llm-agent]
      reference:
        - https://requests.readthedocs.io/
        - https://github.com/C0oki3s/veilgate-rules
      metadata:
        verified: "true"
        source: community
        false_positive_rate: low
        tool: python-requests

  # Rule from miner output.
  - id: VG-UA-002
    feature: ua_token
    bucket: python-httpx/0.27
    posterior: 0.97
    support: 188
    active: true
    info:
      name: Python HTTPX async client default User-Agent
      author: C0oki3s
      severity: medium
      description: |
        Default UA from the HTTPX library, commonly used by modern LLM agent
        frameworks (LangChain, AutoGPT, CrewAI) and async Python automation.
      tags: [ua_token, scanner, python, httpx, llm-agent]
      metadata:
        verified: "true"
        source: community
        false_positive_rate: low
        tool: httpx

  # Rule from human knowledge / tool fingerprint research.
  # No observed traffic needed — posterior and support are omitted.
  # VeilGate seeds the Bayes classifier with synthetic defaults (posterior=0.99,
  # support=10) so the rule takes effect immediately.
  - id: VG-UA-003
    feature: ua_token
    bucket: nuclei/3
    active: true
    info:
      name: Nuclei scanner default User-Agent
      author: C0oki3s
      severity: high
      description: |
        Default User-Agent prefix emitted by the Nuclei vulnerability scanner
        (projectdiscovery). No legitimate user browser ever sends this string.
      impact: |
        Active vulnerability scanning. High confidence of automated probing;
        escalate immediately to tarpit.
      tags: [ua_token, scanner, nuclei, projectdiscovery]
      reference:
        - https://github.com/projectdiscovery/nuclei
      metadata:
        verified: "true"
        source: community
        false_positive_rate: low
        tool: nuclei
```

## Rule Format Reference

Every candidate entry supports the following fields:

```yaml
candidates:
  - id: <string>               # Unique rule ID, e.g. VG-UA-001. Optional but recommended.
    feature: <string>          # Required. Feature family (see Feature Families below).
    bucket: <string>           # Required. Exact bucket value to match.
    posterior: <float>         # Optional. P(agent|bucket) ∈ [0,1]. Omit for human-knowledge rules.
    support: <int>             # Optional. Observation count. Omit for human-knowledge rules.
    active: <bool>             # Required. true enables the rule; false is pending review.
    proposed_at: <string>      # Optional. RFC3339 timestamp. Written by miner; strip before contributing.

    info:                      # Optional block — never inspected by scoring engine.
      name: <string>           # Short human-readable label.
      author: <string>         # GitHub username or email.
      severity: <string>       # One of: info | low | medium | high | critical.
      description: |           # What traffic pattern this detects and why.
        ...
      impact: |                # What a matched client is likely attempting.
        ...
      remediation: |           # Tuning advice for the operator.
        ...
      tags:                    # Filter/search labels. No spaces; use hyphens.
        - scanner
        - python
      reference:               # URLs to threat intel, tool docs, CVEs.
        - https://...
      metadata:                # Free-form string→string quality/tooling signals.
        verified: "true"       # Tested against real agent traffic?
        source: community      # "community" | "miner" | "operator"
        false_positive_rate: low  # "low" | "medium" | "high"
        min_veilgate_version: "0.4.0"  # Earliest compatible release.
        tool: nuclei           # Tool or framework that generates this bucket.
```

### Feature Families

| `feature` | `bucket` format | Example |
| --- | --- | --- |
| `ua_token` | UA library substring | `python-requests`, `go-http-client/1.1` |
| `path_ngram` | URL path 1..n-gram | `admin/config`, `.git/config` |
| `ja4_prefix` | JA4 fingerprint prefix | `t13d1516h2_` |
| `header_set_id` | SHA1 of sorted header names | `a3f2c1...` |
| `timing_bucket` | Interval label | `le_0.1`, `gt_60` |
| `method` | HTTP method | `HEAD`, `TRACE` |

### Severity Guide

| Severity | When to use |
| --- | --- |
| `info` | Unusual but benign, or very low posterior |
| `low` | Weak signal; combine with other rules |
| `medium` | Typical scanner/automation UA or path |
| `high` | Strong agent signal with low FP risk |
| `critical` | Near-certain agent traffic; auto-promote safe |

## LLM Template Generation

The format is intentionally close to Nuclei so any LLM trained on security templates can generate rules from a short prompt. Copy and adapt the prompt below:

```
You are a VeilGate detection rule author. Write a learned candidate rule in YAML
for the following behavioral pattern:

  Feature: ua_token
  Bucket:  <the exact user-agent substring>
  Posterior: <estimated P(agent) from 0.0 to 1.0>
  Support: <how many observations>

Use this exact schema — all fields under `info:` are optional but include as many as
you know:

candidates:
  - id: VG-<FEATURE_ABBREV>-<NNN>
    feature: <feature>
    bucket: <bucket>
    posterior: <float>
    support: <int>
    active: true
    info:
      name: <short label>
      author: <your-github-username>
      severity: <info|low|medium|high|critical>
      description: |
        <1–3 sentences: what traffic this matches and why it is agent-indicative>
      impact: |
        <1–2 sentences: what the client is likely doing>
      tags: [<tag1>, <tag2>]
      reference:
        - <url if known>
      metadata:
        verified: "false"
        source: operator
        false_positive_rate: <low|medium|high>
        tool: <tool name if known>

Rules:
- Never fabricate posterior or support — use real observed values.
- active: true only after manual review.
- Strip proposed_at before contributing.
- Place the file in learned/<feature>.yaml in the veilgate-rules repo.
```

Paste this prompt into any LLM with the observed values and it will produce a
ready-to-review YAML entry consistent with the community schema.

## Fields

### Core fields (required / scoring-relevant)

| Field | Type | Purpose |
| --- | --- | --- |
| `id` | string | Optional unique rule ID (e.g. `VG-UA-001`). Recommended for community rules; omitted in miner output. |
| `feature` | string | Feature family: `ua_token`, `path_ngram`, `header_set_id`, `ja4_prefix`, `timing_bucket`, or `method`. |
| `bucket` | string | Concrete feature bucket to match. |
| `posterior` | float | P(agent \| bucket) ∈ [0,1]. From miner output. **Optional** — omit for human-knowledge rules; defaults to `0.99`. |
| `support` | int | Total observations (agent + human). **Optional** — omit for human-knowledge rules; defaults to `10`. |
| `active` | bool | `true` enables the candidate. Community files ship with `true`; miner output ships with `false` pending review. |
| `proposed_at` | string | RFC3339 timestamp written by the miner. Strip before contributing to the community repo. |

### `info` block (optional — not inspected by scoring engine)

| Field | Type | Purpose |
| --- | --- | --- |
| `info.name` | string | Short human-readable label. |
| `info.author` | string | GitHub username or email of the rule author. |
| `info.severity` | string | Risk level: `info`, `low`, `medium`, `high`, `critical`. |
| `info.description` | string | What traffic pattern this detects and why it is agent-indicative. |
| `info.impact` | string | What a matched client is likely attempting. |
| `info.remediation` | string | Tuning advice for the operator. |
| `info.tags` | list | Search/filter labels. No spaces; use hyphens. |
| `info.reference` | list | URLs to threat-intel reports, tool docs, CVEs. |
| `info.metadata.verified` | string | `"true"` if tested against real agent traffic. |
| `info.metadata.source` | string | `"community"`, `"miner"`, or `"operator"`. |
| `info.metadata.false_positive_rate` | string | `"low"`, `"medium"`, or `"high"`. |
| `info.metadata.min_veilgate_version` | string | Earliest compatible release, e.g. `"0.4.0"`. |
| `info.metadata.tool` | string | Tool or framework that generates this bucket value. |

## Where `posterior` and `support` Come From

You never compute or invent these values. The **ML miner produces them automatically** from live traffic. Here are all the ways to read them:

### Source 1 — `veilgate learned` (easiest)

The miner records `posterior` and `support` for every proposal each pass
(hourly by default):

```bash
veilgate learned list -config /etc/veilgate/veilgate.yaml -status proposed
```

```text
ID  STATUS    SET BY  SOURCE  KEY  FEATURE   BUCKET           POSTERIOR  SUPPORT  LAST SEEN
12  proposed  miner   miner   -    ua_token  python-requests  0.9823     312      2026-05-16T10:00:00Z
```

`posterior` is the Bayesian estimate $P(\text{agent} \mid \text{bucket})$ computed as:

$$\text{posterior} = \frac{\text{agentCount} + 1}{\text{agentCount} + \text{humanCount} + 2}$$

The `+1` / `+2` are Beta(1,1) prior smoothing terms. `support` = `agentCount + humanCount`
over **observed** traffic only; seeds from active rules are never included.

### Source 2 — SQL (most detail)

```bash
sqlite3 -readonly /var/lib/veilgate/events.db \
  "SELECT r.id, s.kind, r.feature, r.bucket, round(r.posterior,4) AS p, r.support, r.status, r.last_run_id
     FROM learned_rules r JOIN rule_sources s ON s.id = r.source_id
    ORDER BY r.posterior DESC LIMIT 20"
```

Each miner pass is a row in `miner_runs` with its thresholds and counts; a
rule whose `last_run_id` is older than the latest run was not re-confirmed by
it.

### Source 3 — Prometheus metrics (real-time, no disk access)

```bash
curl -s http://localhost:9090/metrics | grep veilgate_miner_candidates_total
```

This gives the total number of candidates above threshold — useful for CI health checks but not the per-bucket values.

### Source 4 — `go run ./cmd/mlsmoke` (offline validation)

Runs the production Bayes + miner stack against a scripted agent/human traffic mix and prints the recorded proposals. Use it to test rule thresholds before touching a live deployment:

```bash
go run ./cmd/mlsmoke
```

---

### Timeline to get useful values

The miner fires once per `interval_minutes` (default 60) and only surfaces a bucket once it passes both `min_support` and `min_posterior` thresholds (defaults: 200 and 0.90):

| Traffic volume | Time to first candidate |
| --- | --- |
| 100 req/s | a few hours |
| 10 req/s | ~1 day |
| 1 req/s | ~1 week |
| < 1 req/s | lower `min_support` in `ml.yaml`, or never |

Once a proposal appears with values you trust — high `posterior` (≥ 0.95) and meaningful `support` (≥ 30 after you've reviewed the traffic sample) — copy those exact numbers into your community rule. **Do not guess or round them.**



An active rule is converted to synthetic counts in the classifier's seed layer:

```
support    = min(support, 500)
agentCount = round(posterior × support)
humanCount = support − agentCount
```

`Scorer.ApplySeeds` builds the layer from the database's active rules and
`Bayes.ReplaceSeeds` swaps it in atomically, so the result is the same no
matter how often it runs.

`posterior` and `support` are **optional**. The seeding rules are:

| `posterior` | `support` | Rule type | Behaviour |
| --- | --- | --- | --- |
| `0.97` | `312` | Miner output | Normal: 303 agent + 9 human synthetic observations (support above 500 is capped) |
| `0.95` | *(omitted)* | Operator-specified confidence | Default support=10: 10 agent + 0 human |
| *(omitted)* | *(omitted)* | Human-knowledge / tool fingerprint | Defaults: posterior=0.99, support=10 → 10 agent + 0 human |
| *(omitted)* | `50` | Invalid — posterior required to compute ratio | Skipped |

A human-knowledge rule like `bucket: nuclei/3, active: true` with no numbers is
treated as "known bad, high confidence" and contributes a small but firm agent prior.
This is intentionally conservative — it avoids drowning out live traffic observations
while still biasing the classifier correctly from day one.

## Code Path

- [`internal/persist/learned.go`](../../../internal/persist/learned.go) — miner runs, pack sync, status transitions, history, seeds, v4→v5 migration
- [`internal/persist/schema.go`](../../../internal/persist/schema.go) — `learnedDDL`
- [`internal/learned/sync.go`](../../../internal/learned/sync.go) — packs → database, legacy import, export, seeding
- [`internal/rules/extra_loaders.go`](../../../internal/rules/extra_loaders.go) — `LoadLearnedPacks`, `LoadLegacyLearned`, `ParseLearnedPack`
- [`internal/ml/bayes.go`](../../../internal/ml/bayes.go) — `Bayes.ReplaceSeeds` (seed layer)
- [`internal/ml/scorer.go`](../../../internal/ml/scorer.go) — `Scorer.ApplySeeds`
- [`internal/ml/miner.go`](../../../internal/ml/miner.go) — `Miner.Tick` → `Store.RecordMinerRun`
- [`cmd/veilgate/learned.go`](../../../cmd/veilgate/learned.go) — `veilgate learned`
- [`cmd/veilgate/main.go`](../../../cmd/veilgate/main.go) — startup sync, reload watcher, reseed after miner passes

## Operational Notes

- Review and decide with `veilgate learned list | show | history | promote | reject | retire | reopen`.
  See [Promote learned rules](../../how-to/promote-learned-rules.md).
- Pack files are **hot-reloaded**: a change under `learned/` re-syncs the
  changed packs (unchanged checksums are skipped) and reseeds the classifier.
- A pack that fails to parse is reported and its existing rules are left
  untouched; it is not treated as removed.
- A running proxy applies CLI decisions on its next miner pass or rules reload.
- `ml.yaml` `miner.write_path` is deprecated and ignored.
- The rules directory can be mounted **read-only**: nothing writes into it.
- Learned rules can reveal traffic patterns. Keep exports private until reviewed.

### Upgrading from v1.1.9 or earlier

On first start the database migrates `rule_candidates` into `learned_rules`
(active rows stay active as operator decisions, rejected rows stay rejected)
and drops the old table. If `<rules_dir>/learned.yaml` exists, its active
entries are imported once; inactive entries are not, because the miner
re-proposes them if they still hold. A startup warning asks you to delete the
file afterwards.

## Sharing with the Community

Operators can contribute high-confidence, activated candidates back to the
community rules repository at
[github.com/C0oki3s/veilgate-rules](https://github.com/C0oki3s/veilgate-rules).
This lets patterns discovered on one deployment benefit every operator running
`veilgate update-rules`.

**Before sharing:**

1. Remove or anonymize any bucket values that may identify your application,
   internal paths, or user patterns.
2. Keep only entries with `active: true` and high `posterior` (≥ 0.95) and
   meaningful `support` (≥ 30).
3. Strip `proposed_at` timestamps.
4. Place entries in the appropriate feature-family file under `learned/`.

**Minimal shareable entry:**

```yaml
candidates:
  - feature: ua_token
    bucket: python-httpx/0.27
    posterior: 0.97
    support: 60
    active: true
```

**Contribution workflow:**

```bash
# 1. Export active, reviewed rules in the pack format
veilgate learned export -config /etc/veilgate/veilgate.yaml -status active -source miner \
  -out /tmp/contrib-ua_token.yaml

# 2. Fork C0oki3s/veilgate-rules
# 3. Place entries in a pack under learned/<family>/
# 4. Open a PR describing the traffic pattern observed
```

Community-sourced entries are reviewed for quality and privacy before merge.
Once merged they are included in the next release and picked up automatically:

```bash
veilgate update-rules
```

See [Community Rules — Contributor Guide](../../community-rules-README.md) for
the full contribution and review process.

## Validation

```bash
# Rules by status and source
veilgate learned list -config /etc/veilgate/veilgate.yaml -limit 20

# Re-sync packs now and see what changed
veilgate learned sync -config /etc/veilgate/veilgate.yaml

# List community pack files
ls -R ~/.veilgate/rules/learned/

# Check seeding at startup
veilgate -config configs/veilgate.yaml 2>&1 | grep -E 'seeded|learned'

curl -sS http://127.0.0.1:9090/metrics | grep veilgate_miner_candidates_total
```

## Related

- [`rules/ml.yaml`](ml.md)
- [Promote learned rules](../../how-to/promote-learned-rules.md)
- [Install community rules](../../how-to/install-community-rules.md)
- [Community Rules — Contributor Guide](../../community-rules-README.md)
- [Module veilgate_ml](../../modules/veilgate_ml.md)
