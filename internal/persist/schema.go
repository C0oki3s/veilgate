// Package persist is the SQLite-backed event store. It replaces the
// append-only JSONL capture with something the ML subsystem can actually
// query. Core tables: events and features_rollup for the ML subsystem,
// audit_log, tarpit_canaries, signal_suggestions, and (v5) the learned
// rule tables defined in learnedDDL.
package persist

// ddl is the canonical schema. Applied in one shot on first open; version
// table lets future migrations skip already-applied steps.
const ddl = `
CREATE TABLE IF NOT EXISTS schema_version (
	version INTEGER PRIMARY KEY,
	applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	ts              TEXT    NOT NULL,
	client_id       TEXT    NOT NULL,
	method          TEXT    NOT NULL,
	path            TEXT    NOT NULL,
	user_agent      TEXT    NOT NULL,
	header_bitmap   INTEGER NOT NULL,
	ja3             TEXT,
	ja4             TEXT,
	score           INTEGER NOT NULL,
	signals_json    TEXT    NOT NULL,
	decision        TEXT    NOT NULL,
	features_json   TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_client_ts ON events(client_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);

-- One row per (feature_name, bucket_value). Running counts by weak label.
-- The miner scans this to propose rule candidates.
CREATE TABLE IF NOT EXISTS features_rollup (
	feature      TEXT    NOT NULL,
	bucket       TEXT    NOT NULL,
	agent_count  INTEGER NOT NULL DEFAULT 0,
	human_count  INTEGER NOT NULL DEFAULT 0,
	updated_at   TEXT    NOT NULL,
	PRIMARY KEY (feature, bucket)
);

-- v3: audit_log. Append-only. Hash chain in (prev_hash, hash) so a
-- downstream verifier can detect deletions or rewrites.
CREATE TABLE IF NOT EXISTS audit_log (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	ts        TEXT    NOT NULL,
	actor     TEXT    NOT NULL,
	action    TEXT    NOT NULL,
	target    TEXT,
	outcome   TEXT    NOT NULL,
	detail    TEXT,
	meta_json TEXT,
	prev_hash TEXT    NOT NULL,
	hash      TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor);

-- v3: tarpit_canaries. The tarpit sometimes serves a unique fake admin
-- token / fake admin URL to a visitor; if a later request carries that
-- token, the client almost certainly is an LLM agent regurgitating
-- earlier output. One row per (token, served-to-client). expires_at
-- lets a janitor prune stale rows.
CREATE TABLE IF NOT EXISTS tarpit_canaries (
	token       TEXT    PRIMARY KEY,
	client_id   TEXT    NOT NULL,
	served_at   TEXT    NOT NULL,
	expires_at  TEXT    NOT NULL,
	hits        INTEGER NOT NULL DEFAULT 0,
	last_hit_at TEXT,
	last_hit_by TEXT
);
CREATE INDEX IF NOT EXISTS idx_canary_expires ON tarpit_canaries(expires_at);
CREATE INDEX IF NOT EXISTS idx_canary_client ON tarpit_canaries(client_id);

-- v4: signal_suggestions. One row per named suggestion; upserted on
-- each recommender cycle so the HTTP handler can serve cached results
-- without re-running the full analysis on every request.
CREATE TABLE IF NOT EXISTS signal_suggestions (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	name        TEXT    NOT NULL UNIQUE,
	confidence  REAL    NOT NULL,
	support     INTEGER NOT NULL,
	proposed_at TEXT    NOT NULL,
	json        TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_suggestions_confidence ON signal_suggestions(confidence DESC);
`

// learnedDDL (v5) replaces rules/learned.yaml and the old rule_candidates
// table with normalized tables: every learned rule belongs to a source,
// carries a constrained status, and has an append-only history. YAML is
// only an import/export format from v5 on.
const learnedDDL = `
CREATE TABLE IF NOT EXISTS rule_sources (
	id          INTEGER PRIMARY KEY,
	kind        TEXT    NOT NULL CHECK (kind IN ('miner','community','operator','legacy_import')),
	name        TEXT    NOT NULL CHECK (length(name) > 0),
	checksum    TEXT,
	synced_at   TEXT,
	created_at  TEXT    NOT NULL,
	UNIQUE (kind, name)
);

CREATE TABLE IF NOT EXISTS miner_runs (
	id             INTEGER PRIMARY KEY,
	started_at     TEXT    NOT NULL,
	finished_at    TEXT,
	status         TEXT    NOT NULL CHECK (status IN ('running','ok','failed')),
	min_support    INTEGER NOT NULL CHECK (min_support >= 0),
	min_posterior  REAL    NOT NULL CHECK (min_posterior BETWEEN 0 AND 1),
	observed_total INTEGER NOT NULL CHECK (observed_total >= 0),
	proposed       INTEGER NOT NULL DEFAULT 0 CHECK (proposed >= 0),
	refreshed      INTEGER NOT NULL DEFAULT 0 CHECK (refreshed >= 0),
	auto_promoted  INTEGER NOT NULL DEFAULT 0 CHECK (auto_promoted >= 0),
	error          TEXT
);
CREATE INDEX IF NOT EXISTS idx_miner_runs_started ON miner_runs(started_at);

CREATE TABLE IF NOT EXISTS learned_rules (
	id                INTEGER PRIMARY KEY,
	source_id         INTEGER NOT NULL REFERENCES rule_sources(id) ON DELETE RESTRICT,
	rule_key          TEXT,
	feature           TEXT    NOT NULL CHECK (length(feature) > 0),
	bucket            TEXT    NOT NULL,
	status            TEXT    NOT NULL CHECK (status IN ('proposed','active','rejected','retired')),
	status_set_by     TEXT    NOT NULL CHECK (status_set_by IN ('miner','sync','operator')),
	posterior         REAL    NOT NULL CHECK (posterior BETWEEN 0 AND 1),
	support           INTEGER NOT NULL CHECK (support >= 0),
	name              TEXT,
	author            TEXT,
	severity          TEXT    CHECK (severity IS NULL OR severity IN ('info','low','medium','high','critical')),
	description       TEXT,
	impact            TEXT,
	remediation       TEXT,
	first_seen_at     TEXT    NOT NULL,
	last_seen_at      TEXT    NOT NULL,
	status_changed_at TEXT    NOT NULL,
	last_run_id       INTEGER REFERENCES miner_runs(id) ON DELETE SET NULL,
	UNIQUE (source_id, feature, bucket)
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_learned_rule_key ON learned_rules(source_id, rule_key) WHERE rule_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_learned_status ON learned_rules(status, feature);
CREATE INDEX IF NOT EXISTS idx_learned_run ON learned_rules(last_run_id);

CREATE TABLE IF NOT EXISTS learned_rule_tags (
	rule_id INTEGER NOT NULL REFERENCES learned_rules(id) ON DELETE CASCADE,
	tag     TEXT    NOT NULL CHECK (length(tag) > 0),
	PRIMARY KEY (rule_id, tag)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS learned_rule_refs (
	rule_id INTEGER NOT NULL REFERENCES learned_rules(id) ON DELETE CASCADE,
	url     TEXT    NOT NULL CHECK (length(url) > 0),
	PRIMARY KEY (rule_id, url)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS learned_rule_metadata (
	rule_id INTEGER NOT NULL REFERENCES learned_rules(id) ON DELETE CASCADE,
	key     TEXT    NOT NULL CHECK (length(key) > 0),
	value   TEXT    NOT NULL,
	PRIMARY KEY (rule_id, key)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS learned_rule_history (
	id          INTEGER PRIMARY KEY,
	rule_id     INTEGER NOT NULL REFERENCES learned_rules(id) ON DELETE CASCADE,
	ts          TEXT    NOT NULL,
	actor       TEXT    NOT NULL CHECK (length(actor) > 0),
	action      TEXT    NOT NULL CHECK (action IN ('proposed','imported','promoted','rejected','retired','reopened')),
	from_status TEXT    CHECK (from_status IS NULL OR from_status IN ('proposed','active','rejected','retired')),
	to_status   TEXT    NOT NULL CHECK (to_status IN ('proposed','active','rejected','retired')),
	posterior   REAL,
	support     INTEGER,
	run_id      INTEGER REFERENCES miner_runs(id) ON DELETE SET NULL,
	note        TEXT
);
CREATE INDEX IF NOT EXISTS idx_learned_history_rule ON learned_rule_history(rule_id, id);
`

// feedsDDL (v6) records provenance for public reference feeds installed
// under <rules_dir>/verified_bots: which upstream file each pack came
// from, its upstream version and checksum, and when this instance first
// and last loaded it. Feeds do not create learned rules, so they live in
// their own tables rather than in rule_sources.
const feedsDDL = `
CREATE TABLE IF NOT EXISTS public_feeds (
	id           INTEGER PRIMARY KEY,
	name         TEXT    NOT NULL UNIQUE CHECK (length(name) > 0),
	kind         TEXT    NOT NULL CHECK (kind IN ('verified_bot_ranges','crawler_user_agents')),
	upstream_url TEXT    NOT NULL,
	license      TEXT,
	created_at   TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS public_feed_snapshots (
	id               INTEGER PRIMARY KEY,
	feed_id          INTEGER NOT NULL REFERENCES public_feeds(id) ON DELETE CASCADE,
	pack_path        TEXT    NOT NULL,
	pack_sha256      TEXT    NOT NULL CHECK (length(pack_sha256) = 64),
	upstream_version TEXT,
	upstream_sha256  TEXT,
	entry_count      INTEGER NOT NULL CHECK (entry_count >= 0),
	fetched_at       TEXT,
	first_loaded_at  TEXT    NOT NULL,
	last_loaded_at   TEXT    NOT NULL,
	UNIQUE (feed_id, pack_sha256)
);
CREATE INDEX IF NOT EXISTS idx_feed_snapshots_feed ON public_feed_snapshots(feed_id, last_loaded_at);
`

// evalDDL (v7) turns the event log into an evaluation dataset. Each
// event records the policy it was decided under (policy_versions), and
// labels attach to events through label_batches, so one import (a lab
// run, an operator session, a derivation pass) can be listed, audited
// and removed as a unit. Deleting an event deletes its labels; deleting
// a batch deletes the labels it created.
//
// The new events columns are added by migrateEventColumns because
// SQLite has no ADD COLUMN IF NOT EXISTS; the policy_version foreign key
// is declared there.
const evalDDL = `
CREATE TABLE IF NOT EXISTS policy_versions (
	version            TEXT    PRIMARY KEY CHECK (length(version) > 0),
	veilgate_version   TEXT    NOT NULL,
	mode               TEXT    NOT NULL,
	challenge_threshold INTEGER NOT NULL,
	tarpit_threshold   INTEGER NOT NULL,
	rules_sha256       TEXT    NOT NULL CHECK (length(rules_sha256) = 64),
	rules_files        INTEGER NOT NULL CHECK (rules_files >= 0),
	first_seen_at      TEXT    NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS label_batches (
	id          INTEGER PRIMARY KEY,
	provenance  TEXT    NOT NULL CHECK (provenance IN ('lab','operator','verified_bot','weak_rule')),
	name        TEXT    NOT NULL CHECK (length(name) > 0),
	created_by  TEXT    NOT NULL CHECK (length(created_by) > 0),
	created_at  TEXT    NOT NULL,
	source_sha256 TEXT  CHECK (source_sha256 IS NULL OR length(source_sha256) = 64),
	note        TEXT,
	UNIQUE (provenance, name)
);

CREATE TABLE IF NOT EXISTS event_labels (
	id          INTEGER PRIMARY KEY,
	event_id    INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
	batch_id    INTEGER NOT NULL REFERENCES label_batches(id) ON DELETE CASCADE,
	label       TEXT    NOT NULL CHECK (label IN ('malicious','benign')),
	actor       TEXT    NOT NULL CHECK (length(actor) > 0),
	confidence  REAL    NOT NULL CHECK (confidence > 0 AND confidence <= 1),
	UNIQUE (event_id, batch_id)
);
CREATE INDEX IF NOT EXISTS idx_event_labels_batch ON event_labels(batch_id);

-- One label per event for evaluation: operator beats lab beats
-- verified_bot, and a later batch beats an earlier one of the same
-- provenance. weak_rule labels are derived from the rule score, so they
-- would grade the rules against themselves; they are kept for training
-- (Phase 5) but never appear here.
CREATE VIEW IF NOT EXISTS event_truth AS
SELECT event_id, label, actor, confidence, provenance, batch_id FROM (
	SELECT l.event_id, l.label, l.actor, l.confidence, b.provenance, l.batch_id,
	       ROW_NUMBER() OVER (
	           PARTITION BY l.event_id
	           ORDER BY CASE b.provenance WHEN 'operator' THEN 0 WHEN 'lab' THEN 1 ELSE 2 END,
	                    l.batch_id DESC) AS rn
	FROM event_labels l JOIN label_batches b ON b.id = l.batch_id
	WHERE b.provenance <> 'weak_rule'
) WHERE rn = 1;
`

// eventColumns are the v7 decision-time columns on events. Rows written
// before v7 keep NULL in all of them.
var eventColumns = []struct{ name, decl string }{
	{"request_id", "TEXT"},
	{"status_code", "INTEGER CHECK (status_code IS NULL OR status_code BETWEEN 100 AND 599)"},
	{"rule_score", "INTEGER CHECK (rule_score IS NULL OR rule_score BETWEEN 0 AND 100)"},
	{"ml_points", "INTEGER CHECK (ml_points IS NULL OR ml_points >= 0)"},
	{"policy_version", "TEXT REFERENCES policy_versions(version) ON DELETE RESTRICT"},
}

// shadowDDL (v8) stores what shadow engines (OWASP CRS via Coraza)
// would have done with each event. One verdict per (event, engine);
// matched rule ids go in a child table so false-positive sources can be
// ranked with a join. Both cascade from events.
const shadowDDL = `
CREATE TABLE IF NOT EXISTS shadow_verdicts (
	id             INTEGER PRIMARY KEY,
	event_id       INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
	engine         TEXT    NOT NULL CHECK (length(engine) > 0),
	engine_version TEXT    NOT NULL,
	status         TEXT    NOT NULL CHECK (status IN ('evaluated','skipped','error')),
	would_points   INTEGER NOT NULL CHECK (would_points >= 0),
	would_block    INTEGER NOT NULL CHECK (would_block IN (0, 1)),
	body_bytes     INTEGER NOT NULL CHECK (body_bytes >= 0),
	body_truncated INTEGER NOT NULL CHECK (body_truncated IN (0, 1)),
	duration_us    INTEGER NOT NULL CHECK (duration_us >= 0),
	error          TEXT,
	CHECK (status = 'evaluated' OR (would_points = 0 AND would_block = 0)),
	UNIQUE (event_id, engine)
);

CREATE TABLE IF NOT EXISTS shadow_verdict_rules (
	verdict_id INTEGER NOT NULL REFERENCES shadow_verdicts(id) ON DELETE CASCADE,
	rule_id    INTEGER NOT NULL CHECK (rule_id > 0),
	PRIMARY KEY (verdict_id, rule_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_shadow_rules_rule ON shadow_verdict_rules(rule_id);
`

// schemaVersion 5 adds the learned rule tables and retires
// rule_candidates (migrated by migrateLegacyCandidates); 6 adds the
// public feed provenance tables; 7 adds the evaluation dataset tables
// and the decision-time event columns; 8 adds shadow verdicts.
const schemaVersion = 8
