package guard

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudapp3/tgbot"
	"github.com/cloudapp3/tgbot/tgbottest"
	"github.com/cloudapp3/vmbot/internal/config"
	"github.com/cloudapp3/vmbot/internal/store"
)

func TestServiceEndToEndSilentBlockAuditAndOneClickUnban(t *testing.T) {
	srv := tgbottest.NewServer()
	defer srv.Close()

	bot, err := tgbot.NewBot("123456:test-token", tgbot.WithAPIURL(srv.URL()), tgbot.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewBot() error = %v", err)
	}

	const (
		groupID     = int64(-100555)
		linkedID    = int64(-100556)
		auditChatID = int64(90001)
		adminID     = int64(90001)
		spammerID   = int64(70007)
	)

	cfg := config.Default()
	cfg.BotToken = "123456:test-token"
	cfg.AuditChatID = auditChatID
	cfg.OwnerIDs = map[int64]bool{adminID: true}
	cfg.TrustThreshold = 2
	cfg.CASEnabled = false
	cfg.BioCheckEnabled = true

	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"), cfg.TrustThreshold)
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}

	_, app, err := NewService(cfg, bot, st, nil, nil)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}

	// Queue initial metadata responses: Bot.Me, GetChat(group), GetChatAdministrators(group),
	// DeleteMessage, BanChatMember, SendMessage(audit card).
	mustEnqueue := func(result any) {
		t.Helper()
		if err := srv.Enqueue(http.StatusOK, tgbottest.Envelope{OK: true, Result: result}); err != nil {
			t.Fatalf("Enqueue() error = %v", err)
		}
	}

	mustEnqueue(tgbot.User{ID: 999999, IsBot: true, FirstName: "vmbot", Username: "vmbot_bot"})
	mustEnqueue(map[string]any{"id": groupID, "type": "supergroup", "title": "VPS Community", "linked_chat_id": linkedID, "accent_color_id": 0, "max_reaction_count": 1, "accepted_gift_types": map[string]any{}})
	mustEnqueue([]map[string]any{
		{"status": "creator", "is_anonymous": false, "user": map[string]any{"id": adminID, "is_bot": false, "first_name": "Owner"}},
	})
	mustEnqueue(true) // deleteMessage
	mustEnqueue(true) // banChatMember
	mustEnqueue(map[string]any{"message_id": 501, "date": 1700000000, "chat": map[string]any{"id": auditChatID, "type": "private"}})

	// 1. Spammer sends an ExternalReply cross-channel ad widget with innocent body "👍".
	spamUpdate := &tgbot.Update{
		UpdateID: 1,
		Message: &tgbot.Message{
			MessageID: 88,
			Chat:      &tgbot.Chat{ID: groupID, Type: "supergroup", Title: "VPS Community"},
			From:      &tgbot.User{ID: spammerID, FirstName: "Grey", Username: "grey_ad"},
			Text:      "👍",
			ExternalReply: &tgbot.ExternalReplyInfo{
				Origin: &tgbot.MessageOriginChannel{
					Type: "channel",
					Chat: &tgbot.Chat{ID: -100666777, Title: "Scam Signals", Username: "scam_signals"},
				},
			},
		},
	}
	if err := app.ProcessUpdate(context.Background(), spamUpdate); err != nil {
		t.Fatalf("ProcessUpdate(spam) error = %v", err)
	}

	reqs := srv.Requests()
	methods := make([]string, 0, len(reqs))
	for _, r := range reqs {
		methods = append(methods, r.Method)
	}
	wantMethods := "getMe,getChat,getChatAdministrators,deleteMessage,banChatMember,sendMessage"
	if got := strings.Join(methods, ","); got != wantMethods {
		t.Fatalf("API call sequence = %q, want %q", got, wantMethods)
	}

	// Verify audit card carries inline Unban & Trust callback button.
	auditReq := reqs[len(reqs)-1]
	auditText, _ := auditReq.JSON["text"].(string)
	if !strings.Contains(auditText, "external_reply") {
		t.Fatalf("audit card missing rule code: %q", auditText)
	}
	markupJSON, err := json.Marshal(auditReq.JSON["reply_markup"])
	if err != nil {
		t.Fatal(err)
	}
	var markup tgbot.InlineKeyboardMarkup
	if err := json.Unmarshal(markupJSON, &markup); err != nil {
		t.Fatal(err)
	}

	// 2. Owner taps "✅ 误杀解封并加白" callback button on the audit card.
	mustEnqueue(true) // unbanChatMember
	mustEnqueue(map[string]any{"message_id": 501, "date": 1700000001, "chat": map[string]any{"id": auditChatID, "type": "private"}, "text": "updated"})
	mustEnqueue(true) // answerCallbackQuery

	cbUpdate := &tgbot.Update{
		UpdateID: 2,
		CallbackQuery: &tgbot.CallbackQuery{
			ID:           "cb-1",
			From:         &tgbot.User{ID: adminID, FirstName: "Owner", Username: "owner"},
			ChatInstance: "ci-1",
			Data:         "vmb:unban:-100555:70007",
			Message: &tgbot.Message{
				MessageID:   501,
				Date:        1700000000,
				Chat:        &tgbot.Chat{ID: auditChatID, Type: "private"},
				Text:        "🛡 vmbot 静默拦截审计",
				ReplyMarkup: &markup,
			},
		},
	}
	if err := app.ProcessUpdate(context.Background(), cbUpdate); err != nil {
		t.Fatalf("ProcessUpdate(callback) error = %v", err)
	}

	if _, trusted := st.LookupMember(groupID, spammerID); !trusted {
		t.Fatal("unbanned user was not promoted to trusted whitelist")
	}

	// 3. Whitelisted user now posts freely without triggering deletion.
	beforeCount := len(srv.Requests())
	cleanAfterTrust := &tgbot.Update{
		UpdateID: 3,
		Message: &tgbot.Message{
			MessageID: 89,
			Chat:      &tgbot.Chat{ID: groupID, Type: "supergroup", Title: "VPS Community"},
			From:      &tgbot.User{ID: spammerID, FirstName: "Grey"},
			Text:      "https://t.me/+allowed_now_that_whitelisted",
		},
	}
	if err := app.ProcessUpdate(context.Background(), cleanAfterTrust); err != nil {
		t.Fatalf("ProcessUpdate(whitelisted) error = %v", err)
	}
	if got := len(srv.Requests()); got != beforeCount {
		t.Fatalf("whitelisted user unexpectedly triggered %d API calls", got-beforeCount)
	}
}

func TestServiceAuditCallbackRequiresOriginButtonAndCurrentPermission(t *testing.T) {
	const groupID, auditID, adminID, senderID = -100555, 90001, 90002, 70007
	const validData = "vmb:unban:-100555:70007"
	for _, tc := range []struct {
		name       string
		chatID     int64
		button     string
		owner      bool
		member     any
		unbanFails bool
		allow      bool
	}{
		{name: "wrong audit chat", chatID: 123, button: validData, owner: true},
		{name: "button mismatch", chatID: auditID, button: "vmb:unban:-100555:888", owner: true},
		{name: "expired button", chatID: auditID, owner: true},
		{name: "demoted cached admin", chatID: auditID, button: validData, member: map[string]any{"status": "member"}},
		{name: "admin lacks restrict permission", chatID: auditID, button: validData, member: map[string]any{"status": "administrator"}},
		{name: "failed unban", chatID: auditID, button: validData, owner: true, unbanFails: true},
		{name: "current admin with restrict permission", chatID: auditID, button: validData, member: map[string]any{
			"status": "administrator", "can_restrict_members": true,
		}, allow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := tgbottest.NewServer()
			defer srv.Close()
			bot, err := tgbot.NewBot("123456:test-token", tgbot.WithAPIURL(srv.URL()), tgbot.WithHTTPClient(srv.Client()))
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Default()
			cfg.AuditChatID = auditID
			cfg.OwnerIDs[adminID] = tc.owner
			st, err := store.Open("", cfg.TrustThreshold)
			if err != nil {
				t.Fatal(err)
			}
			svc, app, err := NewService(cfg, bot, st, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			svc.chatMeta[groupID] = cachedChatMeta{admins: map[int64]bool{adminID: true}, expiresAt: time.Now().Add(time.Hour)}

			var want []string
			if tc.member != nil {
				enqueueResult(t, srv, tc.member)
				want = append(want, "getChatMember")
			}
			if tc.unbanFails || tc.allow {
				enqueueResult(t, srv, tc.allow)
				want = append(want, "unbanChatMember")
			}
			if tc.allow {
				enqueueResult(t, srv, map[string]any{"message_id": 501, "chat": map[string]any{"id": auditID, "type": "private"}})
				want = append(want, "editMessageText")
			}
			enqueueResult(t, srv, true)
			want = append(want, "answerCallbackQuery")
			msg := &tgbot.Message{Chat: &tgbot.Chat{ID: tc.chatID, Type: "private"}}
			if tc.button != "" {
				msg.ReplyMarkup = &tgbot.InlineKeyboardMarkup{InlineKeyboard: [][]tgbot.InlineKeyboardButton{
					{{Text: "Recover", CallbackData: tc.button}},
				}}
			}
			upd := &tgbot.Update{CallbackQuery: &tgbot.CallbackQuery{
				ID: "query", From: &tgbot.User{ID: adminID}, Data: validData, Message: msg,
			}}
			err = app.ProcessUpdate(context.Background(), upd)
			if (err != nil) != tc.unbanFails {
				t.Fatalf("ProcessUpdate error = %v", err)
			}
			if _, trusted := st.LookupMember(groupID, senderID); trusted != tc.allow {
				t.Fatalf("target trust = %t, want %t", trusted, tc.allow)
			}
			var methods []string
			for _, req := range srv.Requests() {
				methods = append(methods, req.Method)
			}
			if got, expected := strings.Join(methods, ","), strings.Join(want, ","); got != expected {
				t.Fatalf("calls = %q, want %q", got, expected)
			}
		})
	}
}

func TestServiceGroupAnnouncementsAreNotModerated(t *testing.T) {
	const groupID, linkedID, otherID = -100555, -100556, -100557
	srv := tgbottest.NewServer()
	defer srv.Close()
	bot, err := tgbot.NewBot("123456:test-token", tgbot.WithAPIURL(srv.URL()), tgbot.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.PunishAction = config.PunishDelete
	st, err := store.Open("", cfg.TrustThreshold)
	if err != nil {
		t.Fatal(err)
	}
	_, app, err := NewService(cfg, bot, st, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := func(senderID int64, automatic bool) *tgbot.Update {
		return &tgbot.Update{Message: &tgbot.Message{
			Chat: &tgbot.Chat{ID: groupID, Type: "supergroup"}, MessageID: 1,
			SenderChat: &tgbot.Chat{ID: senderID, Type: "channel"},
			Text:       "https://t.me/+invitation", IsAutomaticForward: automatic,
		}}
	}
	process := func(upd *tgbot.Update) error { return app.ProcessUpdate(context.Background(), upd) }
	for _, upd := range []*tgbot.Update{msg(groupID, false), msg(linkedID, true)} {
		if err := process(upd); err != nil {
			t.Fatal(err)
		}
	}
	if len(srv.Requests()) != 0 {
		t.Fatal("anonymous admin or automatic forward triggered an API request")
	}
	if err := srv.Enqueue(http.StatusBadGateway, tgbottest.Envelope{OK: false, Description: "metadata unavailable"}); err != nil {
		t.Fatal(err)
	}
	if err := process(msg(linkedID, false)); err == nil {
		t.Fatal("expected metadata lookup failure")
	}
	enqueueResult(t, srv, map[string]any{"id": groupID, "type": "supergroup", "linked_chat_id": linkedID})
	enqueueResult(t, srv, []any{})
	if err := process(msg(linkedID, false)); err != nil {
		t.Fatal(err)
	}
	for _, req := range srv.Requests() {
		if req.Method != "getChat" && req.Method != "getChatAdministrators" {
			t.Fatalf("linked channel notification triggered %s", req.Method)
		}
	}
	enqueueResult(t, srv, true)
	if err := process(msg(otherID, false)); err != nil {
		t.Fatal(err)
	}
	reqs := srv.Requests()
	if got := reqs[len(reqs)-1].Method; got != "deleteMessage" {
		t.Fatalf("unapproved sender chat triggered %s, want deleteMessage", got)
	}
}

func TestServiceAuditCanUndoMuteAfterConfigChange(t *testing.T) {
	const groupID, auditID, senderID = -100555, 90001, 70007
	srv := tgbottest.NewServer()
	defer srv.Close()
	bot, err := tgbot.NewBot("123456:test-token", tgbot.WithAPIURL(srv.URL()), tgbot.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.AuditChatID = auditID
	cfg.OwnerIDs[auditID] = true
	st, err := store.Open("", cfg.TrustThreshold)
	if err != nil {
		t.Fatal(err)
	}
	_, app, err := NewService(cfg, bot, st, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	const data = "vmb:unmute:-100555:70007"
	enqueueResult(t, srv, true)
	enqueueResult(t, srv, map[string]any{"message_id": 501, "chat": map[string]any{"id": auditID, "type": "private"}})
	enqueueResult(t, srv, true)
	err = app.ProcessUpdate(context.Background(), &tgbot.Update{CallbackQuery: &tgbot.CallbackQuery{
		ID: "unmute", Data: data, From: &tgbot.User{ID: auditID},
		Message: &tgbot.Message{
			MessageID: 501, Chat: &tgbot.Chat{ID: auditID, Type: "private"},
			ReplyMarkup: &tgbot.InlineKeyboardMarkup{InlineKeyboard: [][]tgbot.InlineKeyboardButton{
				{{Text: "Unmute", CallbackData: data}},
			}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	reqs := srv.Requests()
	if len(reqs) != 3 || reqs[0].Method != "restrictChatMember" {
		t.Fatalf("expected restrictChatMember, editMessageText and answerCallbackQuery")
	}
	perms, ok := reqs[0].JSON["permissions"].(map[string]any)
	if !ok || perms["can_send_messages"] != true || reqs[0].JSON["use_independent_chat_permissions"] != true {
		t.Fatal("restriction was not lifted with explicit independent permissions")
	}
	if _, trusted := st.LookupMember(groupID, senderID); !trusted {
		t.Fatal("successful unmute did not trust the member")
	}
}

func enqueueResult(t *testing.T, srv *tgbottest.Server, result any) {
	t.Helper()
	if err := srv.Enqueue(http.StatusOK, tgbottest.Envelope{OK: true, Result: result}); err != nil {
		t.Fatal(err)
	}
}

func TestServiceTrustLadderPromotesCleanNewcomer(t *testing.T) {
	srv := tgbottest.NewServer()
	defer srv.Close()

	bot, err := tgbot.NewBot("123456:test-token", tgbot.WithAPIURL(srv.URL()), tgbot.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewBot() error = %v", err)
	}

	const (
		groupID  = int64(-100888)
		memberID = int64(333444)
	)
	cfg := config.Default()
	cfg.BotToken = "123456:test-token"
	cfg.TrustThreshold = 2
	cfg.CASEnabled = false
	cfg.BioCheckEnabled = true

	st, err := store.Open(filepath.Join(t.TempDir(), "state.json"), cfg.TrustThreshold)
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	_, app, err := NewService(cfg, bot, st, nil, nil)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}

	// getMe, getChat(group), getChatAdministrators(group), getChat(member profile cached)
	_ = srv.Enqueue(http.StatusOK, tgbottest.Envelope{OK: true, Result: tgbot.User{ID: 999, IsBot: true, Username: "guard_bot"}})
	_ = srv.Enqueue(http.StatusOK, tgbottest.Envelope{OK: true, Result: map[string]any{"id": groupID, "type": "supergroup", "title": "Tech Chat", "accent_color_id": 0, "max_reaction_count": 1, "accepted_gift_types": map[string]any{}}})
	_ = srv.Enqueue(http.StatusOK, tgbottest.Envelope{OK: true, Result: []any{}})
	_ = srv.Enqueue(http.StatusOK, tgbottest.Envelope{OK: true, Result: map[string]any{"id": memberID, "type": "private", "first_name": "Alice", "bio": "Gopher & Linux enthusiast", "accent_color_id": 0, "max_reaction_count": 1, "accepted_gift_types": map[string]any{}}})

	for idx := 1; idx <= 2; idx++ {
		upd := &tgbot.Update{
			UpdateID: int64(idx),
			Message: &tgbot.Message{
				MessageID: int64(100 + idx),
				Chat:      &tgbot.Chat{ID: groupID, Type: "supergroup", Title: "Tech Chat"},
				From:      &tgbot.User{ID: memberID, FirstName: "Alice"},
				Text:      "normal technical discussion",
			},
		}
		if err := app.ProcessUpdate(context.Background(), upd); err != nil {
			t.Fatalf("ProcessUpdate(%d) error = %v", idx, err)
		}
	}

	if _, trusted := st.LookupMember(groupID, memberID); !trusted {
		t.Fatal("Alice should be promoted to trusted after 2 clean messages")
	}
	// Ensure user profile GetChat was cached across the 2 messages (total 4 calls).
	if got := len(srv.Requests()); got != 4 {
		t.Fatalf("total API requests = %d, want 4 (profile cached)", got)
	}
}
