# `verified_bots/` — crawler verification from public feeds

Search engines crawl the way scanners do: many paths, no cookies, no
JavaScript, a non-browser TLS stack. Without help VeilGate scores Googlebot
like any other crawler, which is bad for SEO, and it cannot tell real
Googlebot from a scanner that copies Googlebot's User-Agent.

`<rules_dir>/verified_bots/` holds packs generated from maintained public
sources. VeilGate uses them to sort requests that look like crawlers into
three groups:

| Result | When | Effect | Signal |
| --- | --- | --- | --- |
| **verified** | The UA carries a verifiable bot's token **and** the client IP is in that bot's published ranges (or passes forward-confirmed reverse DNS, if enabled) | `trust: exempt` (default): scoring, tracking and ML training are skipped. `trust: observe`: scored normally | `verified_crawler` (0 points) |
| **spoofed** | The UA claims a verifiable bot but the IP is outside its ranges | Scored normally, plus `spoofed_points` (default 40) | `spoofed_crawler` |
| **declared** | The UA matches a pattern from the crawler-user-agents list (SEO tools, monitors, HTTP libraries, scanners, ...) | Scored normally, plus the points configured for its tags (default 0) | `declared_crawler` |

If `verified_bots/` does not exist, crawler verification is off and
scoring is unchanged.

## Feeds

`veilgate feeds update` installs these packs:

| Pack | Upstream | Kind | Proves |
| --- | --- | --- | --- |
| `google-common-crawlers.yaml` | [common-crawlers.json](https://developers.google.com/static/crawling/ipranges/common-crawlers.json) | IP ranges | `Googlebot`, `Storebot-Google`, `Google-InspectionTool`, `GoogleOther` |
| `google-special-crawlers.yaml` | [special-crawlers.json](https://developers.google.com/static/crawling/ipranges/special-crawlers.json) | IP ranges | `AdsBot-Google`, `Mediapartners-Google`, `APIs-Google`, `Google-Safety` |
| `bingbot.yaml` | [bingbot.json](https://www.bing.com/toolbox/bingbot.json) | IP ranges | `bingbot`, `BingPreview`, `adidxbot`, `msnbot` |
| `crawler-user-agents.yaml` | [monperrus/crawler-user-agents](https://github.com/monperrus/crawler-user-agents) (MIT) | UA patterns | nothing: the crawlers declare themselves |

Google's **user-triggered fetchers** ranges are deliberately left out.
Users trigger those fetches (Apps Script, Google Sites, ...), so an
attacker can send traffic from those IPs. Exempting them would give
anyone a free pass.

Each pack starts with a `source:` block that records the upstream URL,
licence, upstream version (Google and Bing publish a `creationTime`), the
upstream body's sha256 and the fetch time.

## Commands

```sh
# Download every feed into <rules_dir>/verified_bots (or -dir). A feed
# whose upstream sha256 is unchanged is not rewritten. A failing feed
# leaves its existing pack in place and the command exits 1.
veilgate feeds update [-config cfg] [-dir rules_dir] [-feed bingbot,crawler-user-agents]

# Installed packs, plus load history from the database when persistence is on.
veilgate feeds list [-config cfg] [-json]

# Classify one request offline.
veilgate feeds check -ip 66.249.64.10 -ua 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
```

`update` refuses to replace a pack when the upstream answer looks wrong:
any HTTP status other than 200, more than 8 MB, invalid JSON, an invalid
or catch-all (`/0`) prefix, or fewer entries than a per-feed minimum. A
truncated or emptied upstream file therefore cannot turn real crawlers
into "spoofed" ones. Packs are written atomically (temp file + rename).

A running proxy hot-reloads the directory, including when it is first created after startup, removed (verification turns off) or recreated. Refresh the ranges regularly,
for example with a daily cron or systemd timer running
`veilgate feeds update`. Google changes them often, and a stale range list
shows up as `spoofed_crawler` on real Googlebot.

If the rules directory is mounted read-only, run `update` wherever the
rules are built (for example in the rules repo CI) and ship the packs
with the rules.

## `verified_bots/config.yaml`

`update` writes this file once and never overwrites it. Packs are
generated, so make your changes here.

```yaml
enabled: true            # false turns verification off without deleting packs
spoofed_points: 40       # points for spoofed_crawler (0 records the signal only)
default_trust: exempt    # exempt | observe for verified bots
declared_points:         # per crawler-user-agents tag; unlisted tags add 0
  scanner: 20
  http-library: 5
disabled_feeds: []       # pack source names to ignore, e.g. [crawler-user-agents]
reverse_dns:
  enabled: false         # forward-confirmed reverse DNS when the IP is not in a range
  timeout_ms: 500
  cache_ttl_seconds: 21600
```

A config that fails to parse, or an invalid `default_trust`, stops startup
(on reload the previous verifier stays in place). A broken **pack** is
skipped with a warning and the other packs still load.
`signals.yaml` can still disable or re-weight the three signals like any
built-in signal.

Tags in the crawler-user-agents list include `seo`, `monitoring`,
`search-engine`, `scanner`, `advertising`, `social-preview`, `ai-crawler`,
`feed-reader`, `http-library`, `archiver`, `academic` and
`browser-automation`. If a pattern has several tags, it gets the highest
configured value among them.

### Reverse DNS

When `reverse_dns.enabled` is on and a claimed bot's IP is not in its
published ranges, VeilGate checks the IP's PTR name against the bot's
`rdns_suffixes` (for example `googlebot.com`, `google.com`,
`search.msn.com`). It then resolves that name forward and requires the
same IP back. The suffix must match on a label boundary, so
`notgooglebot.com` does not pass for `googlebot.com`.

Results are cached per IP and bot for `cache_ttl_seconds`. A lookup that
times out is not cached, so the next request tries again. The lookup runs
on the request path only for claimed-but-unranged requests. Most
deployments can leave it off, because the published ranges cover the
crawlers.

## Trust and honeypots

A verified bot with `trust: exempt` bypasses everything, including
honeypot paths and decoys. That matches how CDNs treat verified bots.
Published ranges belong to the search engine, so an attacker cannot
originate traffic from them. If you would rather keep scoring verified
crawlers and only record that they were verified, set
`default_trust: observe` (or `trust: observe` on a bot in a hand-written
pack).

## Provenance in the database

With persistence enabled, every load records the packs in two tables
(schema v6):

* `public_feeds`: one row per feed (name, kind, upstream URL, licence).
* `public_feed_snapshots`: one row per distinct pack the instance loaded
  (`feed_id` → `public_feeds`, pack sha256, upstream version and sha256,
  entry count, fetch time, first and last load time).

`veilgate feeds list` shows them. Together they answer which range list a
given decision was made with.

## Performance

Verifiable bots are matched by case-insensitive token, then by CIDR.
The ~1,500 declared patterns run through an Aho-Corasick prefilter on
each pattern's required literal, so only candidates run their regular
expression. Results are cached per User-Agent. On the lab machine a new
User-Agent costs about 13 µs and a cached one about 1 µs. Each candidate pattern runs at most once per User-Agent, and only the first 2 KB of the header is matched (patterns that use `$` or `\b` see the real bytes after the cut, so the cut never counts as the end of the header). A hostile header that repeats a candidate literal stays linear: a 140 KB one costs about 1 ms. Headers over 2 KB are not cached. Patterns that
Go's RE2 cannot compile (look-arounds) or that match the empty string are
dropped when the pack is generated.

## Code path

* `internal/feeds`: downloads the feeds, validates them and writes packs (`veilgate feeds update`).
* `internal/rules/verified_bots.go`: pack and config loader (`rules.LoadVerifiedBots`).
* `internal/goodbot`: the verifier (CIDR, rDNS, declared patterns, caches).
* `internal/detector/scorer_goodbot.go`: scorer hook; runs right after the `trusted_ips` check.
* `internal/persist/feeds.go`: provenance tables.
