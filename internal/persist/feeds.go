package persist

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// FeedPack is the provenance of one loaded public-feed pack.
type FeedPack struct {
	Name            string // source.name, unique per feed
	Kind            string // "verified_bot_ranges" | "crawler_user_agents"
	URL             string
	License         string
	PackPath        string // relative to the rules dir
	PackSHA256      string
	UpstreamVersion string
	UpstreamSHA256  string
	Entries         int
	FetchedAt       string
}

// FeedStatus is one feed with its most recently loaded snapshot.
type FeedStatus struct {
	FeedPack
	Snapshots     int
	FirstLoadedAt string
	LastLoadedAt  string
}

// RecordFeedPacks upserts each feed and records the pack snapshot. A pack
// already seen (same feed, same sha256) only refreshes last_loaded_at. It
// returns how many new snapshots were recorded. All packs are written in
// one transaction.
func (s *Store) RecordFeedPacks(packs []FeedPack) (int, error) {
	if s == nil || len(packs) == 0 {
		return 0, nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	added := 0
	for _, p := range packs {
		if p.Name == "" || p.PackPath == "" {
			return 0, fmt.Errorf("feed pack needs name and path: %+v", p)
		}
		var license any
		if p.License != "" {
			license = p.License
		}
		if _, err := tx.Exec(`
INSERT INTO public_feeds (name, kind, upstream_url, license, created_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(name) DO UPDATE SET kind = excluded.kind,
	upstream_url = excluded.upstream_url, license = excluded.license`,
			p.Name, p.Kind, p.URL, license, now); err != nil {
			return 0, fmt.Errorf("feed %s: %w", p.Name, err)
		}
		var feedID int64
		if err := tx.QueryRow(`SELECT id FROM public_feeds WHERE name = ?`, p.Name).Scan(&feedID); err != nil {
			return 0, fmt.Errorf("feed %s: %w", p.Name, err)
		}
		res, err := tx.Exec(`
INSERT INTO public_feed_snapshots (feed_id, pack_path, pack_sha256, upstream_version,
	upstream_sha256, entry_count, fetched_at, first_loaded_at, last_loaded_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(feed_id, pack_sha256) DO NOTHING`,
			feedID, p.PackPath, p.PackSHA256, nullStr(p.UpstreamVersion), nullStr(p.UpstreamSHA256),
			p.Entries, nullStr(p.FetchedAt), now, now)
		if err != nil {
			return 0, fmt.Errorf("feed %s snapshot: %w", p.Name, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			added++
			continue
		}
		if _, err := tx.Exec(`UPDATE public_feed_snapshots SET last_loaded_at = ?, pack_path = ?
WHERE feed_id = ? AND pack_sha256 = ?`, now, p.PackPath, feedID, p.PackSHA256); err != nil {
			return 0, fmt.Errorf("feed %s snapshot: %w", p.Name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return added, nil
}

// ListFeeds returns every recorded feed with its latest snapshot, ordered
// by name.
func (s *Store) ListFeeds() ([]FeedStatus, error) {
	if s == nil {
		return nil, errors.New("persist: store is nil")
	}
	rows, err := s.db.Query(`
SELECT f.name, f.kind, f.upstream_url, COALESCE(f.license, ''),
	sn.pack_path, sn.pack_sha256, COALESCE(sn.upstream_version, ''), COALESCE(sn.upstream_sha256, ''),
	sn.entry_count, COALESCE(sn.fetched_at, ''), sn.first_loaded_at, sn.last_loaded_at,
	(SELECT COUNT(*) FROM public_feed_snapshots c WHERE c.feed_id = f.id)
FROM public_feeds f
JOIN public_feed_snapshots sn ON sn.id = (
	SELECT id FROM public_feed_snapshots WHERE feed_id = f.id
	ORDER BY last_loaded_at DESC, id DESC LIMIT 1)
ORDER BY f.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FeedStatus
	for rows.Next() {
		var f FeedStatus
		if err := rows.Scan(&f.Name, &f.Kind, &f.URL, &f.License, &f.PackPath, &f.PackSHA256,
			&f.UpstreamVersion, &f.UpstreamSHA256, &f.Entries, &f.FetchedAt,
			&f.FirstLoadedAt, &f.LastLoadedAt, &f.Snapshots); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func nullStr(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }
