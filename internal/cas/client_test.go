package cas

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestCASClientCachesAndFailsOpen(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Query().Get("user_id") {
		case "999":
			_, _ = w.Write([]byte(`{"ok":true,"result":{"offenses":3}}`))
		case "500":
			w.WriteHeader(http.StatusBadGateway)
		default:
			_, _ = w.Write([]byte(`{"ok":false,"description":"Record not found."}`))
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL, srv.Client())

	banned, err := client.IsBanned(context.Background(), 999)
	if err != nil || !banned {
		t.Fatalf("IsBanned(999) = (%t, %v), want (true, nil)", banned, err)
	}
	// Second lookup must hit cache.
	banned2, err := client.IsBanned(context.Background(), 999)
	if err != nil || !banned2 || hits.Load() != 1 {
		t.Fatalf("cache miss: banned=%t err=%v hits=%d", banned2, err, hits.Load())
	}

	clean, err := client.IsBanned(context.Background(), 100)
	if err != nil || clean {
		t.Fatalf("IsBanned(100) = (%t, %v), want (false, nil)", clean, err)
	}

	failOpen, err := client.IsBanned(context.Background(), 500)
	if err == nil || failOpen {
		t.Fatalf("IsBanned(500) = (%t, %v), want (false, non-nil error)", failOpen, err)
	}
}
