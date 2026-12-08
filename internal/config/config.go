package config

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// PunishAction defines how vmbot enforces a spam verdict after deleting the message.
type PunishAction string

const (
	PunishBan    PunishAction = "ban"
	PunishMute   PunishAction = "mute"
	PunishDelete PunishAction = "delete"
)

// Config holds runtime settings for vmbot.
type Config struct {
	BotToken                       string
	APIURL                         string
	AuditChatID                    int64
	OwnerIDs                       map[int64]bool
	StateFile                      string
	TrustThreshold                 int
	PunishAction                   PunishAction
	MuteDuration                   time.Duration
	CASEnabled                     bool
	CASBaseURL                     string
	BioCheckEnabled                bool
	BlockPersonalChannelOnFirstMsg bool
	ExtraKeywords                  []string
	WebhookAddr                    string
	WebhookPath                    string
	WebhookSecret                  string
	WebhookURL                     string
	Workers                        int
	QueueSize                      int
	HandlerTimeout                 time.Duration
}

// Default returns a baseline configuration suitable for most Telegram groups.
func Default() Config {
	return Config{
		StateFile:                      "state.json",
		TrustThreshold:                 5,
		PunishAction:                   PunishBan,
		MuteDuration:                   24 * time.Hour,
		CASEnabled:                     true,
		CASBaseURL:                     "https://api.cas.chat",
		BioCheckEnabled:                true,
		BlockPersonalChannelOnFirstMsg: true,
		WebhookPath:                    "/telegram/webhook",
		Workers:                        8,
		QueueSize:                      256,
		HandlerTimeout:                 20 * time.Second,
		OwnerIDs:                       make(map[int64]bool),
	}
}

// Load parses configuration from environment variables and optional CLI flags.
func Load(args []string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	cfg := Default()

	if v := strings.TrimSpace(getenv("BOT_TOKEN")); v != "" {
		cfg.BotToken = v
	}
	if v := strings.TrimSpace(getenv("BOT_API_URL")); v != "" {
		cfg.APIURL = v
	}
	if v := strings.TrimSpace(getenv("AUDIT_CHAT_ID")); v != "" {
		parsed, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("invalid AUDIT_CHAT_ID %q: %w", v, err)
		}
		cfg.AuditChatID = parsed
	}
	if v := strings.TrimSpace(getenv("OWNER_IDS")); v != "" {
		owners, err := parseIDSet(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OWNER_IDS: %w", err)
		}
		cfg.OwnerIDs = owners
	}
	if v := strings.TrimSpace(getenv("STATE_FILE")); v != "" {
		cfg.StateFile = v
	}
	if v := strings.TrimSpace(getenv("TRUST_THRESHOLD")); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed < 1 {
			return Config{}, fmt.Errorf("TRUST_THRESHOLD must be >= 1, got %q", v)
		}
		cfg.TrustThreshold = parsed
	}
	if v := strings.TrimSpace(getenv("PUNISH_ACTION")); v != "" {
		cfg.PunishAction = PunishAction(strings.ToLower(v))
	}
	if v := strings.TrimSpace(getenv("MUTE_DURATION")); v != "" {
		dur, err := time.ParseDuration(v)
		if err != nil || dur <= 0 {
			return Config{}, fmt.Errorf("invalid MUTE_DURATION %q", v)
		}
		cfg.MuteDuration = dur
	}
	if v := strings.TrimSpace(getenv("CAS_ENABLED")); v != "" {
		parsed, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid CAS_ENABLED %q: %w", v, err)
		}
		cfg.CASEnabled = parsed
	}
	if v := strings.TrimSpace(getenv("CAS_BASE_URL")); v != "" {
		cfg.CASBaseURL = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(getenv("BIO_CHECK_ENABLED")); v != "" {
		parsed, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid BIO_CHECK_ENABLED %q: %w", v, err)
		}
		cfg.BioCheckEnabled = parsed
	}
	if v := strings.TrimSpace(getenv("BLOCK_PERSONAL_CHANNEL_ON_FIRST_MSG")); v != "" {
		parsed, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid BLOCK_PERSONAL_CHANNEL_ON_FIRST_MSG %q: %w", v, err)
		}
		cfg.BlockPersonalChannelOnFirstMsg = parsed
	}
	if v := strings.TrimSpace(getenv("EXTRA_KEYWORDS")); v != "" {
		cfg.ExtraKeywords = splitCSV(v)
	}
	if v := strings.TrimSpace(getenv("WEBHOOK_ADDR")); v != "" {
		cfg.WebhookAddr = v
	}
	if v := strings.TrimSpace(getenv("WEBHOOK_PATH")); v != "" {
		cfg.WebhookPath = v
	}
	if v := strings.TrimSpace(getenv("WEBHOOK_SECRET")); v != "" {
		cfg.WebhookSecret = v
	}
	if v := strings.TrimSpace(getenv("WEBHOOK_URL")); v != "" {
		cfg.WebhookURL = v
	}
	if v := strings.TrimSpace(getenv("WORKERS")); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed < 1 {
			return Config{}, fmt.Errorf("WORKERS must be >= 1, got %q", v)
		}
		cfg.Workers = parsed
	}
	if v := strings.TrimSpace(getenv("QUEUE_SIZE")); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed < 0 {
			return Config{}, fmt.Errorf("QUEUE_SIZE must be >= 0, got %q", v)
		}
		cfg.QueueSize = parsed
	}

	fs := flag.NewFlagSet("vmbot", flag.ContinueOnError)
	var ownersFlag string
	var keywordsFlag string
	var actionFlag string
	fs.Func("token", "Telegram bot token (or BOT_TOKEN)", func(v string) error {
		cfg.BotToken = v
		return nil
	})
	fs.StringVar(&cfg.APIURL, "api-url", cfg.APIURL, "Custom Telegram Bot API base URL")
	fs.Int64Var(&cfg.AuditChatID, "audit-chat", cfg.AuditChatID, "Private user/group chat ID for interception cards")
	fs.StringVar(&ownersFlag, "owners", "", "Comma-separated owner user IDs")
	fs.StringVar(&cfg.StateFile, "state-file", cfg.StateFile, "Path to persistent JSON state file")
	fs.IntVar(&cfg.TrustThreshold, "trust-threshold", cfg.TrustThreshold, "Clean messages required for trust promotion")
	fs.StringVar(&actionFlag, "punish", string(cfg.PunishAction), "Punishment action: ban | mute | delete")
	fs.DurationVar(&cfg.MuteDuration, "mute-duration", cfg.MuteDuration, "Mute duration when punish=mute")
	fs.BoolVar(&cfg.CASEnabled, "cas", cfg.CASEnabled, "Enable Combot Anti-Spam check")
	fs.BoolVar(&cfg.BioCheckEnabled, "bio-check", cfg.BioCheckEnabled, "Enable newcomer GetChat Bio & PersonalChat inspection")
	fs.BoolVar(&cfg.BlockPersonalChannelOnFirstMsg, "block-personal-channel", cfg.BlockPersonalChannelOnFirstMsg, "Flag newcomers mounting a PersonalChat channel with promo signals")
	fs.StringVar(&keywordsFlag, "extra-keywords", "", "Comma-separated extra blocked keywords")
	fs.StringVar(&cfg.WebhookAddr, "webhook-addr", cfg.WebhookAddr, "HTTP listen address for webhook mode (empty = long polling)")
	fs.StringVar(&cfg.WebhookPath, "webhook-path", cfg.WebhookPath, "HTTP path for webhook endpoint")
	fs.Func("webhook-secret", "Webhook X-Telegram-Bot-Api-Secret-Token", func(v string) error {
		cfg.WebhookSecret = v
		return nil
	})
	fs.StringVar(&cfg.WebhookURL, "webhook-url", cfg.WebhookURL, "Public HTTPS URL to register via setWebhook on startup")
	fs.IntVar(&cfg.Workers, "workers", cfg.Workers, "Concurrent update workers")
	fs.IntVar(&cfg.QueueSize, "queue-size", cfg.QueueSize, "Bounded dispatcher queue size")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}

	if ownersFlag != "" {
		owners, err := parseIDSet(ownersFlag)
		if err != nil {
			return Config{}, fmt.Errorf("invalid -owners: %w", err)
		}
		for id := range owners {
			cfg.OwnerIDs[id] = true
		}
	}
	if keywordsFlag != "" {
		cfg.ExtraKeywords = append(cfg.ExtraKeywords, splitCSV(keywordsFlag)...)
	}
	if actionFlag != "" {
		cfg.PunishAction = PunishAction(strings.ToLower(strings.TrimSpace(actionFlag)))
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks required fields and invariants.
func (cfg *Config) Validate() error {
	if strings.TrimSpace(cfg.BotToken) == "" {
		return fmt.Errorf("BOT_TOKEN (or -token) is required")
	}
	if cfg.TrustThreshold < 1 {
		return fmt.Errorf("trust threshold must be >= 1")
	}
	switch cfg.PunishAction {
	case PunishBan, PunishMute, PunishDelete:
	default:
		return fmt.Errorf("unsupported punish action %q (want ban, mute, or delete)", cfg.PunishAction)
	}
	if cfg.WebhookAddr != "" && strings.TrimSpace(cfg.WebhookSecret) == "" {
		return fmt.Errorf("WEBHOOK_SECRET (or -webhook-secret) is required when webhook mode is enabled")
	}
	if cfg.AuditChatID > 0 {
		cfg.OwnerIDs[cfg.AuditChatID] = true
	}
	return nil
}

func parseIDSet(raw string) (map[int64]bool, error) {
	out := make(map[int64]bool)
	for _, part := range splitCSV(raw) {
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse user ID %q: %w", part, err)
		}
		out[id] = true
	}
	return out, nil
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
