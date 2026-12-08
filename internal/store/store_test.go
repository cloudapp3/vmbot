package store

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestFlushRetriesFailedPublication(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "blocked")
	path := filepath.Join(dir, "state.json")
	st, err := Open(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	st.RecordCleanMessage(-100, 42)
	if err := st.Flush(); err == nil {
		t.Fatal("Flush should fail while the parent path is a file")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Open(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	if rec, _ := reloaded.LookupMember(-100, 42); rec.ApprovedCount != 1 {
		t.Fatalf("retried snapshot lost the update: %+v", rec)
	}
}

func TestConcurrentFlushesPersistTheLatestSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st, err := Open(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	const workers = 24
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			st.RecordBlock(-100, "group", "test")
			if err := st.Flush(); err != nil {
				t.Errorf("Flush: %v", err)
			}
			if _, err := Open(path, 5); err != nil {
				t.Errorf("read snapshot during concurrent writes: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	reloaded, err := Open(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	stats, _ := reloaded.SnapshotStats(-100)
	if stats.Total != workers || stats.ByRule["test"] != workers {
		t.Fatalf("reloaded stats = %+v, want %d blocks", stats, workers)
	}
}

func TestStoreTrustLadderAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "state.json")
	st, err := Open(path, 3)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}

	const chatID = int64(-100123)
	const userID = int64(42)

	if _, trusted := st.LookupMember(chatID, userID); trusted {
		t.Fatal("new user should not be trusted")
	}
	if st.RecordCleanMessage(chatID, userID) {
		t.Fatal("msg 1 should not promote")
	}
	if st.RecordCleanMessage(chatID, userID) {
		t.Fatal("msg 2 should not promote")
	}
	if !st.RecordCleanMessage(chatID, userID) {
		t.Fatal("msg 3 should promote user to trusted")
	}

	st.RecordBlock(chatID, "Test Group", "external_reply")
	if err := st.Flush(); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	reloaded, err := Open(path, 3)
	if err != nil {
		t.Fatalf("Open(reloaded) error = %v", err)
	}
	if _, trusted := reloaded.LookupMember(chatID, userID); !trusted {
		t.Fatal("reloaded user lost trusted state")
	}
	stats, trustedCount := reloaded.SnapshotStats(chatID)
	if stats.Total != 1 || stats.ByRule["external_reply"] != 1 || trustedCount != 1 {
		t.Fatalf("unexpected stats=%+v trustedCount=%d", stats, trustedCount)
	}
}
