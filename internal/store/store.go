package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// MemberRecord stores per-chat trust progression for one user.
type MemberRecord struct {
	ApprovedCount int   `json:"approved_count"`
	Whitelisted   bool  `json:"whitelisted,omitempty"`
	UpdatedAt     int64 `json:"updated_at"`
}

// ChatStats tracks cumulative interception counts for one group.
type ChatStats struct {
	ChatTitle   string           `json:"chat_title,omitempty"`
	Total       int64            `json:"total"`
	ByRule      map[string]int64 `json:"by_rule,omitempty"`
	Unbanned    int64            `json:"unbanned,omitempty"`
	LastBlocked int64            `json:"last_blocked,omitempty"`
}

type persistedSnapshot struct {
	Version            int                     `json:"version"`
	Members            map[string]MemberRecord `json:"members"`
	AllowedSenderChats map[string]bool         `json:"allowed_sender_chats,omitempty"`
	Stats              map[string]ChatStats    `json:"stats"`
}

// Store persists member trust states and moderation metrics using atomic file replacement.
type Store struct {
	path           string
	trustThreshold int

	mu                 sync.RWMutex
	flushMu            sync.Mutex
	members            map[string]MemberRecord
	allowedSenderChats map[string]bool
	stats              map[string]ChatStats
	dirty              bool
}

// Open loads an existing state snapshot from path or initializes a fresh store.
func Open(path string, trustThreshold int) (*Store, error) {
	if trustThreshold < 1 {
		trustThreshold = 5
	}
	st := &Store{
		path:               path,
		trustThreshold:     trustThreshold,
		members:            make(map[string]MemberRecord),
		allowedSenderChats: make(map[string]bool),
		stats:              make(map[string]ChatStats),
	}
	if path == "" {
		return st, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return nil, fmt.Errorf("read state file %s: %w", path, err)
	}
	if len(raw) == 0 {
		return st, nil
	}

	var snap persistedSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("decode state file %s: %w", path, err)
	}
	if snap.Members != nil {
		st.members = snap.Members
	}
	if snap.AllowedSenderChats != nil {
		st.allowedSenderChats = snap.AllowedSenderChats
	}
	if snap.Stats != nil {
		st.stats = snap.Stats
	}
	return st, nil
}

func memberKey(chatID, userID int64) string {
	return strconv.FormatInt(chatID, 10) + ":" + strconv.FormatInt(userID, 10)
}

func chatKey(chatID int64) string {
	return strconv.FormatInt(chatID, 10)
}

// LookupMember returns the current trust record and whether the user is trusted.
func (st *Store) LookupMember(chatID, userID int64) (MemberRecord, bool) {
	st.mu.RLock()
	rec := st.members[memberKey(chatID, userID)]
	st.mu.RUnlock()
	trusted := rec.Whitelisted || rec.ApprovedCount >= st.trustThreshold
	return rec, trusted
}

// RecordCleanMessage increments a member's clean message count and reports whether
// the member just crossed the trust threshold.
func (st *Store) RecordCleanMessage(chatID, userID int64) (promoted bool) {
	key := memberKey(chatID, userID)
	st.mu.Lock()
	rec := st.members[key]
	wasTrusted := rec.Whitelisted || rec.ApprovedCount >= st.trustThreshold
	rec.ApprovedCount++
	rec.UpdatedAt = time.Now().Unix()
	st.members[key] = rec
	st.dirty = true
	nowTrusted := rec.Whitelisted || rec.ApprovedCount >= st.trustThreshold
	st.mu.Unlock()
	return !wasTrusted && nowTrusted
}

// SetWhitelisted explicitly trusts or untrusts a user in a group and flushes to disk.
func (st *Store) SetWhitelisted(chatID, userID int64, whitelisted bool) error {
	key := memberKey(chatID, userID)
	st.mu.Lock()
	rec := st.members[key]
	rec.Whitelisted = whitelisted
	if whitelisted && rec.ApprovedCount < st.trustThreshold {
		rec.ApprovedCount = st.trustThreshold
	}
	rec.UpdatedAt = time.Now().Unix()
	st.members[key] = rec
	st.dirty = true
	st.mu.Unlock()
	return st.Flush()
}

// ResetMember clears a member's trust progress after a spam hit.
func (st *Store) ResetMember(chatID, userID int64) {
	key := memberKey(chatID, userID)
	st.mu.Lock()
	delete(st.members, key)
	st.dirty = true
	st.mu.Unlock()
}

// IsSenderChatAllowed reports whether an external channel identity was explicitly approved.
func (st *Store) IsSenderChatAllowed(chatID, senderChatID int64) bool {
	st.mu.RLock()
	allowed := st.allowedSenderChats[memberKey(chatID, senderChatID)]
	st.mu.RUnlock()
	return allowed
}

// AllowSenderChat whitelists a channel identity in a group and flushes state.
func (st *Store) AllowSenderChat(chatID, senderChatID int64) error {
	st.mu.Lock()
	st.allowedSenderChats[memberKey(chatID, senderChatID)] = true
	st.dirty = true
	st.mu.Unlock()
	return st.Flush()
}

// RecordBlock increments interception statistics for a group and rule.
func (st *Store) RecordBlock(chatID int64, chatTitle, rule string) {
	key := chatKey(chatID)
	st.mu.Lock()
	cs := st.stats[key]
	if chatTitle != "" {
		cs.ChatTitle = chatTitle
	}
	if cs.ByRule == nil {
		cs.ByRule = make(map[string]int64)
	}
	cs.Total++
	cs.ByRule[rule]++
	cs.LastBlocked = time.Now().Unix()
	st.stats[key] = cs
	st.dirty = true
	st.mu.Unlock()
}

// RecordUnban increments false-positive unban count for audit transparency.
func (st *Store) RecordUnban(chatID int64) {
	key := chatKey(chatID)
	st.mu.Lock()
	cs := st.stats[key]
	cs.Unbanned++
	st.stats[key] = cs
	st.dirty = true
	st.mu.Unlock()
}

// SnapshotStats returns an isolated copy of global or single-chat statistics.
func (st *Store) SnapshotStats(chatID int64) (ChatStats, int) {
	st.mu.RLock()
	defer st.mu.RUnlock()

	trustedCount := 0
	prefix := ""
	if chatID != 0 {
		prefix = strconv.FormatInt(chatID, 10) + ":"
	}
	for key, rec := range st.members {
		if prefix != "" && (len(key) <= len(prefix) || key[:len(prefix)] != prefix) {
			continue
		}
		if rec.Whitelisted || rec.ApprovedCount >= st.trustThreshold {
			trustedCount++
		}
	}

	if chatID != 0 {
		cs := st.stats[chatKey(chatID)]
		cloned := ChatStats{
			ChatTitle:   cs.ChatTitle,
			Total:       cs.Total,
			Unbanned:    cs.Unbanned,
			LastBlocked: cs.LastBlocked,
			ByRule:      make(map[string]int64, len(cs.ByRule)),
		}
		for k, v := range cs.ByRule {
			cloned.ByRule[k] = v
		}
		return cloned, trustedCount
	}

	agg := ChatStats{ByRule: make(map[string]int64)}
	for _, cs := range st.stats {
		agg.Total += cs.Total
		agg.Unbanned += cs.Unbanned
		if cs.LastBlocked > agg.LastBlocked {
			agg.LastBlocked = cs.LastBlocked
		}
		for k, v := range cs.ByRule {
			agg.ByRule[k] += v
		}
	}
	return agg, trustedCount
}

// Flush writes dirty state atomically to disk via temp-file rename.
func (st *Store) Flush() (flushErr error) {
	if st == nil || st.path == "" {
		return nil
	}

	// Serialize snapshot and publication so an older flush cannot replace a newer one.
	st.flushMu.Lock()
	defer st.flushMu.Unlock()

	st.mu.Lock()
	if !st.dirty {
		st.mu.Unlock()
		return nil
	}
	snap := persistedSnapshot{
		Version:            1,
		Members:            make(map[string]MemberRecord, len(st.members)),
		AllowedSenderChats: make(map[string]bool, len(st.allowedSenderChats)),
		Stats:              make(map[string]ChatStats, len(st.stats)),
	}
	for k, v := range st.members {
		snap.Members[k] = v
	}
	for k, v := range st.allowedSenderChats {
		snap.AllowedSenderChats[k] = v
	}
	for k, v := range st.stats {
		byRule := make(map[string]int64, len(v.ByRule))
		for rk, rv := range v.ByRule {
			byRule[rk] = rv
		}
		v.ByRule = byRule
		snap.Stats[k] = v
	}
	st.dirty = false
	st.mu.Unlock()
	defer func() {
		if flushErr != nil {
			st.mu.Lock()
			st.dirty = true
			st.mu.Unlock()
		}
	}()

	encoded, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state snapshot: %w", err)
	}
	dir := filepath.Dir(st.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create state directory %s: %w", dir, err)
		}
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(st.path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(encoded); err != nil {
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmp.Name(), st.path); err != nil {
		return fmt.Errorf("atomic rename state file: %w", err)
	}
	return nil
}
