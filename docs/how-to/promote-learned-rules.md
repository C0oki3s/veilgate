# How to promote learned rules

> **Goal:** Review the (feature, bucket) rules the ML miner proposes and
> turn the trustworthy ones into active classifier priors, without
> auto-promoting on production.

Since v1.2.0, learned rules live in the persist database
(`persist.path`, usually `/var/lib/veilgate/events.db`). The miner no
longer writes `learned.yaml`, and every decision is recorded with who made
it and why. See [learned.md](../config/rules/learned.md) for the data model.

**On this page:**

1. [Where proposals come from](#where-proposals-come-from)
2. [Step 1 — wait for proposals](#step-1--wait-for-proposals)
3. [Step 2 — review](#step-2--review)
4. [Step 3 — promote or reject](#step-3--promote-or-reject)
5. [Step 4 — observe the change](#step-4--observe-the-change)
6. [Undoing a decision](#undoing-a-decision)
7. [Sharing rules](#sharing-rules)

## Where proposals come from

1. The detector scores every request and assigns a weak label: `agent` if
   the score reaches the challenge threshold, `human` if it is 0, and no
   label otherwise.
2. The Bayes classifier counts the request's (feature, bucket) pairs per
   label.
3. On a timer (default hourly) the miner walks the **observed** counts and
   records every pair above `min_support` and `min_posterior` as a
   `proposed` rule. Each pass is a row in `miner_runs`.
4. Seeds from active rules are never mined, so a prior can't come back as a
   "discovery".

Keep `auto_promote_confidence: 0.0` on production. Weak labels come from the
rules themselves, so a high posterior is not proof of abuse.

## Step 1 — wait for proposals

Default cadence is once an hour with `min_support: 200`.

| Traffic volume | Time to first proposal |
| --- | --- |
| 100 req/sec | a few hours |
| 10 req/sec | a day |
| 1 req/sec | a week |
| < 1 req/sec | likely never; lower `min_support` if you accept more noise |

```bash
veilgate learned list -config /etc/veilgate/veilgate.yaml -status proposed
```

```text
ID  STATUS    SET BY  SOURCE  KEY  FEATURE   BUCKET     POSTERIOR  SUPPORT  LAST SEEN
41  proposed  miner   miner   -    ua_token  hexstrike  0.9870     412      2026-12-15T08:00:00Z
42  proposed  miner   miner   -    method    GET        0.9999     28903    2026-12-15T08:00:00Z
```

## Step 2 — review

Read row 41 as: *"`ua_token=hexstrike` was seen on 412 weakly labelled
requests, and 98.7% of them were labelled agent."*

Ask, for each proposal:

- **Would a real visitor ever produce this?** `method=GET` (row 42) is on
  every browser request. Its high posterior only means scanners send more
  GETs than browsers do in this sample. Reject it.
- **Is the support from many clients or one?** A single noisy scanner can
  produce hundreds of observations.
- **Is it already covered by a rule?** If `signals.yaml` already flags the
  UA, promoting adds little.

```bash
veilgate learned show 41 -config /etc/veilgate/veilgate.yaml
veilgate learned history 41 -config /etc/veilgate/veilgate.yaml
```

## Step 3 — promote or reject

```bash
veilgate learned promote 41 -config /etc/veilgate/veilgate.yaml -note "HexStrike AI UA, verified in capture"
veilgate learned reject  42 -config /etc/veilgate/veilgate.yaml -note "every browser sends GET"
```

Each command writes a `learned_rule_history` row and an `audit_log` entry
under your `$USER` (override with `-actor`). An operator decision is
final: the miner and community pack syncs never change it.

## Step 4 — observe the change

A running proxy applies decisions on the next miner pass or rules reload.
Active rules become a **seed layer** in the classifier: a bounded prior
(support capped at 500) that is replaced on every reload, never added to.

```bash
journalctl -u veilgate | grep 'learned rule seeds applied'
```

Then watch the `ml_agent_score` signal in the dashboard for the affected
traffic.

## Undoing a decision

| From | Command | To |
| --- | --- | --- |
| active | `reject <id>` | rejected |
| rejected | `promote <id>` or `reopen <id>` | active or proposed |
| any | `retire <id>` | retired |
| retired | `reopen <id>` | proposed |

Invalid transitions (for example `promote` on an active rule) exit with
status 2 and change nothing.

## Sharing rules

Export active rules in the community pack format and contribute them to
`veilgate-rules/learned/`:

```bash
veilgate learned export -config /etc/veilgate/veilgate.yaml -status active -out my-rules.yaml
```

## Related

- [learned.md](../config/rules/learned.md) — schema and lifecycle
- [ml.md](../config/rules/ml.md) — miner thresholds
- [Online ML](../functionalities/online-ml.md)
