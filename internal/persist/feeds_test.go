package persist

import (
	"path/filepath"
	"strings"
	"testing"
)

func feedPack(name, sha string, n int) FeedPack {
	return FeedPack{Name: name, Kind: "verified_bot_ranges", URL: "https://example.test/" + name,
		License: "test", PackPath: "verified_bots/" + name + ".yaml", PackSHA256: strings.Repeat(sha, 64),
		UpstreamVersion: "v-" + sha, Entries: n, FetchedAt: "2026-12-15T00:00:00Z"}
}

func TestRecordFeedPacksSnapshots(t *testing.T) {
	s, err := Open(Config{Path: filepath.Join(t.TempDir(), "f.db"), QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	n, err := s.RecordFeedPacks([]FeedPack{feedPack("google", "a", 10), feedPack("bing", "b", 5)})
	if err != nil || n != 2 {
		t.Fatalf("first record: n=%d err=%v", n, err)
	}
	// Reload of the same packs: no new snapshots.
	if n, err := s.RecordFeedPacks([]FeedPack{feedPack("google", "a", 10), feedPack("bing", "b", 5)}); err != nil || n != 0 {
		t.Fatalf("reload: n=%d err=%v", n, err)
	}
	// Google updates upstream.
	if n, err := s.RecordFeedPacks([]FeedPack{feedPack("google", "c", 12)}); err != nil || n != 1 {
		t.Fatalf("update: n=%d err=%v", n, err)
	}
	fs, err := s.ListFeeds()
	if err != nil || len(fs) != 2 {
		t.Fatalf("list: %v %+v", err, fs)
	}
	if fs[0].Name != "bing" || fs[1].Name != "google" || fs[1].Snapshots != 2 || fs[1].Entries != 12 || fs[1].UpstreamVersion != "v-c" {
		t.Fatalf("list = %+v", fs)
	}

	// Constraints: bad kind and bad checksum are rejected atomically.
	bad := feedPack("x", "d", 1)
	bad.Kind = "nope"
	if _, err := s.RecordFeedPacks([]FeedPack{feedPack("y", "e", 1), bad}); err == nil {
		t.Fatal("bad kind accepted")
	}
	short := feedPack("z", "f", 1)
	short.PackSHA256 = "abc"
	if _, err := s.RecordFeedPacks([]FeedPack{short}); err == nil {
		t.Fatal("short sha accepted")
	}
	if fs, _ := s.ListFeeds(); len(fs) != 2 {
		t.Fatalf("failed batch left rows: %+v", fs)
	}
	// FK: snapshot rows require a feed.
	if _, err := s.db.Exec(`INSERT INTO public_feed_snapshots (feed_id, pack_path, pack_sha256, entry_count, first_loaded_at, last_loaded_at)
VALUES (999, 'p', ?, 1, 't', 't')`, strings.Repeat("a", 64)); err == nil {
		t.Fatal("orphan snapshot accepted")
	}
	var v int
	s.db.QueryRow(`SELECT MAX(version) FROM schema_version`).Scan(&v)
	if v < 6 {
		t.Fatalf("schema version %d, want >= 6", v)
	}
}
