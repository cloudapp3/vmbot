package config

import "testing"

func TestLoadFromEnvAndFlags(t *testing.T) {
	env := map[string]string{
		"BOT_TOKEN":       "123:test",
		"AUDIT_CHAT_ID":   "88888",
		"OWNER_IDS":       "111,222",
		"TRUST_THRESHOLD": "3",
		"PUNISH_ACTION":   "mute",
		"MUTE_DURATION":   "12h",
		"EXTRA_KEYWORDS":  "spamOne, spamTwo",
	}
	cfg, err := Load([]string{"-workers=4"}, func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.TrustThreshold != 3 || cfg.PunishAction != PunishMute || cfg.Workers != 4 {
		t.Fatalf("unexpected cfg = %+v", cfg)
	}
	if !cfg.OwnerIDs[111] || !cfg.OwnerIDs[222] || !cfg.OwnerIDs[88888] {
		t.Fatalf("OwnerIDs = %+v, want 111, 222, and positive AuditChatID 88888", cfg.OwnerIDs)
	}
	if len(cfg.ExtraKeywords) != 2 {
		t.Fatalf("ExtraKeywords = %+v", cfg.ExtraKeywords)
	}
}

func TestWebhookRequiresSecret(t *testing.T) {
	_, err := Load(
		[]string{"-token=123:test", "-webhook-addr=:8080"},
		func(string) string { return "" },
	)
	if err == nil {
		t.Fatal("Load() error = nil, want missing webhook secret error")
	}
}
