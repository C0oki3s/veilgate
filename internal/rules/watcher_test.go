package rules

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatcherDebouncedReload(t *testing.T) {
	dir := t.TempDir()
	w, err := NewWatcher(dir)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	defer w.fsw.Close()
	w.debounce = 30 * time.Millisecond

	var calls atomic.Int64
	w.Register("sample.yaml", func() error {
		calls.Add(1)
		return nil
	})

	// Three rapid schedules must coalesce into a single reload.
	for i := 0; i < 3; i++ {
		w.schedule("sample.yaml", nil)
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("want 1 reload, got %d", got)
	}
	ok, fail := w.Stats()
	if ok != 1 || fail != 0 {
		t.Fatalf("stats ok=%d fail=%d", ok, fail)
	}
}

func TestHolderAtomicSwap(t *testing.T) {
	type cfg struct{ N int }
	h := NewHolder(&cfg{N: 1})
	if h.Load().N != 1 {
		t.Fatalf("initial load: %d", h.Load().N)
	}
	h.Store(&cfg{N: 42})
	if h.Load().N != 42 {
		t.Fatalf("post-store load: %d", h.Load().N)
	}
}

// A subdirectory registered with WatchSubdir before it exists must be
// watched once created, keep firing for later file changes, fire on
// removal, and be picked up again when recreated.
func TestWatchSubdirCreatedAfterStart(t *testing.T) {
	dir := t.TempDir()
	w, err := NewWatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	w.debounce = 20 * time.Millisecond
	var calls atomic.Int64
	w.Register("verified_bots", func() error { calls.Add(1); return nil })
	if err := w.WatchSubdir("verified_bots", "verified_bots"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx, nil)

	waitFor := func(what string, want int64) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for calls.Load() < want {
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d reloads, want >= %d", what, calls.Load(), want)
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(60 * time.Millisecond) // let debounced duplicates settle
	}
	sub := filepath.Join(dir, "verified_bots")
	time.Sleep(50 * time.Millisecond)
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	waitFor("create dir", 1)

	n := calls.Load()
	os.WriteFile(filepath.Join(sub, "config.yaml"), []byte("enabled: false\n"), 0o644)
	waitFor("edit file in new dir", n+1)

	n = calls.Load()
	os.WriteFile(filepath.Join(sub, "notes.txt"), []byte("x"), 0o644)
	time.Sleep(150 * time.Millisecond)
	if calls.Load() != n {
		t.Fatal("non-YAML file must not trigger a reload")
	}

	if err := os.RemoveAll(sub); err != nil {
		t.Fatal(err)
	}
	waitFor("remove dir", n+1)

	n = calls.Load()
	os.Mkdir(sub, 0o755)
	waitFor("recreate dir", n+1)
	n = calls.Load()
	os.WriteFile(filepath.Join(sub, "pack.yaml"), []byte("x: 1\n"), 0o644)
	waitFor("edit file in recreated dir", n+1)
}
