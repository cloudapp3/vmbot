package guard

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cloudapp3/tgbot"
	"github.com/cloudapp3/tgbot/ext"
	"github.com/cloudapp3/tgbot/tgutil"
	"github.com/cloudapp3/vmbot/internal/cas"
	"github.com/cloudapp3/vmbot/internal/config"
	"github.com/cloudapp3/vmbot/internal/detector"
	"github.com/cloudapp3/vmbot/internal/store"
)

const (
	chatMetaCacheTTL    = 10 * time.Minute
	userProfileCacheTTL = 30 * time.Minute
	maxProfileCacheSize = 4096
)

var auditCallbackPattern = regexp.MustCompile(`^vmb:(unban|unbanchat|unmute|trust|allowchat|keep):(-\d+):(-?\d+)$`)

type cachedChatMeta struct {
	linkedChatID int64
	admins       map[int64]bool
	expiresAt    time.Time
}

type cachedProfile struct {
	info      *tgbot.ChatFullInfo
	expiresAt time.Time
}

// Service coordinates Telegram routing, spam detection, silent enforcement, and private audit cards.
type Service struct {
	cfg      config.Config
	bot      *tgbot.Bot
	store    *store.Store
	cas      *cas.Client
	detector *detector.Detector
	logger   *slog.Logger

	metaMu       sync.RWMutex
	chatMeta     map[int64]cachedChatMeta
	profileMu    sync.RWMutex
	userProfiles map[int64]cachedProfile
}

// NewService wires together a Service and registers all handlers onto an ext.Application.
func NewService(
	cfg config.Config,
	bot *tgbot.Bot,
	st *store.Store,
	casClient *cas.Client,
	logger *slog.Logger,
) (*Service, *ext.Application, error) {
	if bot == nil {
		return nil, nil, fmt.Errorf("bot is nil")
	}
	if st == nil {
		return nil, nil, fmt.Errorf("store is nil")
	}
	if logger == nil {
		logger = slog.Default()
	}

	svc := &Service{
		cfg:          cfg,
		bot:          bot,
		store:        st,
		cas:          casClient,
		detector:     detector.New(cfg.ExtraKeywords),
		logger:       logger,
		chatMeta:     make(map[int64]cachedChatMeta),
		userProfiles: make(map[int64]cachedProfile),
	}

	app, err := ext.NewApplication(
		bot,
		ext.WithMaxConcurrentUpdates(cfg.Workers),
		ext.WithUpdateQueueSize(cfg.QueueSize),
		ext.WithHandlerTimeout(cfg.HandlerTimeout),
		ext.WithErrorHandler(func(_ context.Context, c *ext.Context, err error) {
			var updateID int64
			if c != nil && c.Update != nil {
				updateID = c.Update.UpdateID
			}
			logger.Warn("update handler error", "update_id", updateID, "error", err)
		}),
		ext.WithPanicHandler(func(_ context.Context, _ *ext.Context, err *ext.PanicError) {
			logger.Error("recovered handler panic", "error", err)
		}),
	)
	if err != nil {
		return nil, nil, err
	}

	// Priority -20: Admin / private commands (/start, /status, /stats, /trust).
	cmdGroup := app.GroupWithPriority(-20, ext.CommandFilter())
	cmdGroup.AddHandler(ext.NewCommandHandler("start", svc.handleStart))
	cmdGroup.AddHandler(ext.NewCommandHandler("status", svc.handleStatus))
	cmdGroup.AddHandler(ext.NewCommandHandler("stats", svc.handleStats))
	cmdGroup.AddHandler(ext.NewCommandHandler("trust", svc.handleTrustCommand))

	// Priority -10: Inline audit card callbacks (Unban & Trust / Keep Banned).
	cbGroup := app.GroupWithPriority(-10, ext.UpdateTypeFilter(ext.UpdateTypeCallbackQuery))
	cbGroup.AddHandler(ext.NewCallbackQueryHandler(auditCallbackPattern, svc.handleAuditCallback))

	// Priority 0: Group message & edited-message moderation cascade.
	modGroup := app.GroupWithPriority(0, ext.UpdateTypeFilter(ext.UpdateTypeMessage, ext.UpdateTypeEditedMessage))
	modGroup.AddHandler(ext.NewMessageHandler(nil, svc.handleGroupMessage))

	return svc, app, nil
}

// CheckCAS implements detector.ProfileInspector.
func (svc *Service) CheckCAS(ctx context.Context, userID int64) (bool, error) {
	if svc.cas == nil {
		return false, nil
	}
	return svc.cas.IsBanned(ctx, userID)
}

// FetchUserProfile implements detector.ProfileInspector with an in-memory TTL cache.
func (svc *Service) FetchUserProfile(ctx context.Context, userID int64) (*tgbot.ChatFullInfo, error) {
	now := time.Now()
	svc.profileMu.RLock()
	cached, ok := svc.userProfiles[userID]
	svc.profileMu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		return cached.info, nil
	}

	info, err := svc.bot.GetChat(ctx, &tgbot.GetChatParams{ChatID: userID})
	if err != nil {
		return nil, err
	}

	svc.profileMu.Lock()
	if len(svc.userProfiles) >= maxProfileCacheSize {
		for k, v := range svc.userProfiles {
			if now.After(v.expiresAt) {
				delete(svc.userProfiles, k)
			}
		}
		if len(svc.userProfiles) >= maxProfileCacheSize {
			svc.userProfiles = make(map[int64]cachedProfile)
		}
	}
	infoCopy := info
	svc.userProfiles[userID] = cachedProfile{
		info:      &infoCopy,
		expiresAt: now.Add(userProfileCacheTTL),
	}
	svc.profileMu.Unlock()
	return &infoCopy, nil
}

func (svc *Service) handleStart(ctx context.Context, c *ext.Context) error {
	msg := c.EffectiveMessage()
	if msg == nil || msg.Chat == nil || msg.Chat.Type != "private" {
		return nil
	}
	c.StopPropagation()
	text := "<b>vmbot v0.1</b> — 零验证码 Telegram 群组反灰产/反广告机器人\n\n" +
		"• 专治 2026 跨频道引用挂件 (<code>external_reply</code>)、主页简介/绑定频道引流、频道马甲与快拍广告\n" +
		"• 群内静默秒删零刷屏，私聊推送审计卡片支持一键误杀解封加白\n\n" +
		"<b>使用方式：</b>将本机器人拉入群组并授予 <i>删除消息</i> 与 <i>封禁用户</i> 管理员权限即可生效。\n" +
		"常用指令：/stats 查看拦截统计 · /status 检查权限状态\n\n" +
		"<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot\">cloudapp3/vmbot</a> · Built on <a href=\"https://github.com/cloudapp3/tgbot\">cloudapp3/tgbot</a></i>"
	_, err := c.Bot.SendMessage(ctx, &tgbot.SendMessageParams{
		ChatID:             msg.Chat.ID,
		Text:               text,
		ParseMode:          "HTML",
		LinkPreviewOptions: tgbot.LinkPreviewOptions{IsDisabled: true},
	})
	return err
}

func (svc *Service) handleStatus(ctx context.Context, c *ext.Context) error {
	msg := c.EffectiveMessage()
	if msg == nil || msg.Chat == nil {
		return nil
	}
	if msg.Chat.Type != "private" && (msg.From == nil || !svc.isOperatorOrGroupAdmin(ctx, msg.Chat.ID, msg.From.ID, false)) {
		c.StopPropagation()
		return nil
	}
	c.StopPropagation()

	text := fmt.Sprintf(
		"<b>vmbot 运行正常</b>\n• 信任晋升阈值：<code>%d</code> 条正常消息\n• 处置动作：<code>%s</code>\n• CAS 云黑名单：<code>%t</code>\n• 新人主页 Bio/频道核验：<code>%t</code>",
		svc.cfg.TrustThreshold, svc.cfg.PunishAction, svc.cfg.CASEnabled, svc.cfg.BioCheckEnabled,
	)
	_, err := c.Bot.SendMessage(ctx, &tgbot.SendMessageParams{
		ChatID:          msg.Chat.ID,
		MessageThreadID: msg.MessageThreadID,
		Text:            text,
		ParseMode:       "HTML",
	})
	return err
}

func (svc *Service) handleStats(ctx context.Context, c *ext.Context) error {
	msg := c.EffectiveMessage()
	if msg == nil || msg.Chat == nil {
		return nil
	}
	var scopeChatID int64
	if msg.Chat.Type != "private" {
		if msg.From == nil || !svc.isOperatorOrGroupAdmin(ctx, msg.Chat.ID, msg.From.ID, false) {
			c.StopPropagation()
			return nil
		}
		scopeChatID = msg.Chat.ID
	} else if len(svc.cfg.OwnerIDs) > 0 && (msg.From == nil || !svc.cfg.OwnerIDs[msg.From.ID]) {
		c.StopPropagation()
		return nil
	}
	c.StopPropagation()

	stats, trustedMembers := svc.store.SnapshotStats(scopeChatID)
	var b strings.Builder
	b.WriteString("<b>vmbot 拦截统计简报</b>\n")
	fmt.Fprintf(&b, "• 累计静默拦截：<b>%d</b> 条\n", stats.Total)
	fmt.Fprintf(&b, "• 已晋升信任成员：<b>%d</b> 人\n", trustedMembers)
	if stats.Unbanned > 0 {
		fmt.Fprintf(&b, "• 管理员误杀恢复：<b>%d</b> 次\n", stats.Unbanned)
	}
	if len(stats.ByRule) > 0 {
		b.WriteString("\n<b>按规则分布：</b>\n")
		rules := make([]string, 0, len(stats.ByRule))
		for rule := range stats.ByRule {
			rules = append(rules, rule)
		}
		sort.Strings(rules)
		for _, rule := range rules {
			fmt.Fprintf(&b, "• <code>%s</code>: %d\n", EscapeHTML(rule), stats.ByRule[rule])
		}
	}
	b.WriteString("\n<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot\">cloudapp3/vmbot</a> · Built on <a href=\"https://github.com/cloudapp3/tgbot\">cloudapp3/tgbot</a></i>")

	_, err := c.Bot.SendMessage(ctx, &tgbot.SendMessageParams{
		ChatID:             msg.Chat.ID,
		MessageThreadID:    msg.MessageThreadID,
		Text:               b.String(),
		ParseMode:          "HTML",
		LinkPreviewOptions: tgbot.LinkPreviewOptions{IsDisabled: true},
	})
	return err
}

func (svc *Service) handleTrustCommand(ctx context.Context, c *ext.Context) error {
	msg := c.EffectiveMessage()
	if msg == nil || msg.Chat == nil || msg.From == nil {
		return nil
	}
	c.StopPropagation()

	targetChatID := msg.Chat.ID
	var targetUserID int64

	_, args, _ := c.Command()
	fields := strings.Fields(args)
	if msg.Chat.Type == "private" {
		if len(fields) != 2 {
			_, _ = c.Bot.SendMessage(ctx, &tgbot.SendMessageParams{
				ChatID: msg.Chat.ID,
				Text:   "用法：/trust <group_chat_id> <user_id>",
			})
			return nil
		}
		var err1, err2 error
		targetChatID, err1 = strconv.ParseInt(fields[0], 10, 64)
		targetUserID, err2 = strconv.ParseInt(fields[1], 10, 64)
		if err1 != nil || err2 != nil {
			return nil
		}
	} else {
		if msg.ReplyToMessage != nil && msg.ReplyToMessage.From != nil {
			targetUserID = msg.ReplyToMessage.From.ID
		} else if len(fields) == 1 {
			parsed, err := strconv.ParseInt(fields[0], 10, 64)
			if err == nil {
				targetUserID = parsed
			}
		}
	}
	if targetUserID <= 0 || !svc.isOperatorOrGroupAdmin(ctx, targetChatID, msg.From.ID, false) {
		return nil
	}

	if err := svc.store.SetWhitelisted(targetChatID, targetUserID, true); err != nil {
		return err
	}
	_, err := c.Bot.SendMessage(ctx, &tgbot.SendMessageParams{
		ChatID:          msg.Chat.ID,
		MessageThreadID: msg.MessageThreadID,
		Text:            fmt.Sprintf("已将用户 <code>%d</code> 加入本群信任白名单。", targetUserID),
		ParseMode:       "HTML",
	})
	return err
}

func (svc *Service) handleGroupMessage(ctx context.Context, c *ext.Context) error {
	msg := c.EffectiveMessage()
	if msg == nil || msg.Chat == nil {
		return nil
	}
	if msg.Chat.Type != "group" && msg.Chat.Type != "supergroup" {
		return nil
	}
	if isPureServiceEvent(msg) {
		return nil
	}

	// Automatic forwards from the group's own linked broadcast channel or anonymous group admin.
	if msg.IsAutomaticForward {
		return nil
	}
	if msg.SenderChat != nil && msg.SenderChat.ID == msg.Chat.ID {
		return nil
	}

	if msg.From != nil {
		if me, err := svc.bot.Me(ctx); err == nil && msg.From.ID == me.ID {
			return nil
		}
	}

	meta, err := svc.resolveChatMeta(ctx, msg.Chat.ID)
	if err != nil {
		// Without the linked chat and administrator metadata, moderation can
		// mistake the group's own announcements or administrators for spam.
		return err
	}
	if msg.SenderChat != nil {
		if (meta.linkedChatID != 0 && msg.SenderChat.ID == meta.linkedChatID) ||
			svc.store.IsSenderChatAllowed(msg.Chat.ID, msg.SenderChat.ID) {
			return nil
		}
	}

	var approvedCount int
	if msg.From != nil {
		if meta.admins[msg.From.ID] || svc.cfg.OwnerIDs[msg.From.ID] {
			return nil
		}
		rec, trusted := svc.store.LookupMember(msg.Chat.ID, msg.From.ID)
		if trusted {
			return nil
		}
		approvedCount = rec.ApprovedCount
	}

	verdict := svc.detector.Evaluate(ctx, detector.Input{
		Message:                      msg,
		LinkedChatID:                 meta.linkedChatID,
		ApprovedMessages:             approvedCount,
		CASEnabled:                   svc.cfg.CASEnabled,
		BioCheckEnabled:              svc.cfg.BioCheckEnabled,
		BlockPersonalChannelFirstMsg: svc.cfg.BlockPersonalChannelOnFirstMsg,
	}, svc)

	if !verdict.Spam {
		// Only promote trust on fresh messages (not edits) with real content from a human user.
		if c.UpdateType() == ext.UpdateTypeMessage && msg.From != nil && !msg.From.IsBot {
			svc.store.RecordCleanMessage(msg.Chat.ID, msg.From.ID)
			return svc.store.Flush()
		}
		return nil
	}

	return svc.enforceAndAudit(ctx, msg, verdict)
}

func (svc *Service) enforceAndAudit(ctx context.Context, msg *tgbot.Message, verdict detector.Verdict) error {
	// 1. Silent message deletion in group.
	deleted, delErr := svc.bot.DeleteMessage(ctx, &tgbot.DeleteMessageParams{
		ChatID:    msg.Chat.ID,
		MessageID: msg.MessageID,
	})
	if delErr != nil || !deleted {
		svc.logger.Warn("delete spam message failed", "chat_id", msg.Chat.ID, "message_id", msg.MessageID, "error", delErr)
	}

	// 2. Apply configured punishment.
	actionTaken := "deleted"
	if delErr != nil {
		actionTaken = "delete failed"
	}
	recovery := "trust"
	if msg.SenderChat != nil && msg.SenderChat.ID != msg.Chat.ID {
		recovery = "allowchat"
		if svc.cfg.PunishAction == config.PunishBan {
			if applied, err := svc.bot.BanChatSenderChat(ctx, &tgbot.BanChatSenderChatParams{
				ChatID:       msg.Chat.ID,
				SenderChatID: msg.SenderChat.ID,
			}); err == nil && applied {
				actionTaken += " + banned_sender_chat"
				recovery = "unbanchat"
			}
		}
	} else if msg.From != nil {
		svc.store.ResetMember(msg.Chat.ID, msg.From.ID)
		switch svc.cfg.PunishAction {
		case config.PunishBan:
			if applied, err := svc.bot.BanChatMember(ctx, &tgbot.BanChatMemberParams{
				ChatID:         msg.Chat.ID,
				UserID:         msg.From.ID,
				RevokeMessages: true,
			}); err == nil && applied {
				actionTaken += " + banned"
				recovery = "unban"
			}
		case config.PunishMute:
			until := time.Now().Add(svc.cfg.MuteDuration).Unix()
			if applied, err := svc.bot.RestrictChatMember(ctx, &tgbot.RestrictChatMemberParams{
				ChatID:      msg.Chat.ID,
				UserID:      msg.From.ID,
				Permissions: tgbot.ChatPermissions{},
				UntilDate:   until,
			}); err == nil && applied {
				actionTaken += fmt.Sprintf(" + muted(%s)", svc.cfg.MuteDuration)
				recovery = "unmute"
			}
		}
	}

	svc.store.RecordBlock(msg.Chat.ID, msg.Chat.Title, verdict.Rule)
	flushErr := svc.store.Flush()

	if svc.cfg.AuditChatID == 0 {
		return flushErr
	}

	// 3. Push private audit card with 1-click false-positive recovery button.
	cardText, markup := svc.buildAuditCard(msg, verdict, actionTaken, recovery)
	_, err := svc.bot.SendMessage(ctx, &tgbot.SendMessageParams{
		ChatID:             svc.cfg.AuditChatID,
		Text:               cardText,
		ParseMode:          "HTML",
		LinkPreviewOptions: tgbot.LinkPreviewOptions{IsDisabled: true},
		ReplyMarkup:        markup,
	})
	if err != nil {
		svc.logger.Warn("send audit card failed", "audit_chat_id", svc.cfg.AuditChatID, "error", err)
	}
	return flushErr
}

func (svc *Service) buildAuditCard(msg *tgbot.Message, verdict detector.Verdict, actionTaken, recovery string) (string, *tgbot.InlineKeyboardMarkup) {
	chatLabel := EscapeHTML(msg.Chat.Title)
	if chatLabel == "" {
		chatLabel = strconv.FormatInt(msg.Chat.ID, 10)
	}

	var senderLabel string
	var unbanCallback string
	if msg.SenderChat != nil && msg.SenderChat.ID != msg.Chat.ID {
		senderLabel = fmt.Sprintf("频道马甲 %s (<code>%d</code>)", EscapeHTML(msg.SenderChat.Title), msg.SenderChat.ID)
		unbanCallback = fmt.Sprintf("vmb:%s:%d:%d", recovery, msg.Chat.ID, msg.SenderChat.ID)
	} else if msg.From != nil {
		fullName := strings.TrimSpace(msg.From.FirstName + " " + msg.From.LastName)
		if msg.From.Username != "" {
			senderLabel = fmt.Sprintf("%s (@%s, <code>%d</code>)", EscapeHTML(fullName), EscapeHTML(msg.From.Username), msg.From.ID)
		} else {
			senderLabel = fmt.Sprintf("%s (<code>%d</code>)", EscapeHTML(fullName), msg.From.ID)
		}
		unbanCallback = fmt.Sprintf("vmb:%s:%d:%d", recovery, msg.Chat.ID, msg.From.ID)
	} else {
		senderLabel = "未知发送者"
	}

	snippet := strings.TrimSpace(msg.Text)
	if snippet == "" {
		snippet = strings.TrimSpace(msg.Caption)
	}
	if snippet == "" {
		snippet = "[非文本消息]"
	}
	runes := []rune(snippet)
	if len(runes) > 160 {
		snippet = string(runes[:160]) + "…"
	}

	var b strings.Builder
	b.WriteString("🛡 <b>vmbot 静默拦截审计</b>\n")
	fmt.Fprintf(&b, "• 群组：<b>%s</b> (<code>%d</code>)\n", chatLabel, msg.Chat.ID)
	fmt.Fprintf(&b, "• 对象：%s\n", senderLabel)
	fmt.Fprintf(&b, "• 命中规则：<code>%s</code> (%s)\n", EscapeHTML(verdict.Rule), EscapeHTML(verdict.Reason))
	if verdict.Evidence != "" {
		fmt.Fprintf(&b, "• 证据摘要：<code>%s</code>\n", EscapeHTML(verdict.Evidence))
	}
	fmt.Fprintf(&b, "• 处置状态：<code>%s</code>\n", EscapeHTML(actionTaken))
	fmt.Fprintf(&b, "• 内容快照：<pre>%s</pre>", EscapeHTML(snippet))

	if unbanCallback == "" {
		return b.String(), nil
	}
	keepCallback := fmt.Sprintf("vmb:keep:%d:0", msg.Chat.ID)
	recoveryLabel := "✅ 加入信任白名单"
	switch recovery {
	case "unban", "unbanchat":
		recoveryLabel = "✅ 误杀解封并加白"
	case "unmute":
		recoveryLabel = "✅ 解除禁言并加白"
	}
	keyboard := tgutil.InlineKeyboard(
		tgutil.InlineKeyboardRow(
			tgutil.CallbackButton(recoveryLabel, unbanCallback),
			tgutil.CallbackButton("🔒 维持处置", keepCallback),
		),
	)
	return b.String(), keyboard
}

func (svc *Service) handleAuditCallback(ctx context.Context, c *ext.Context) error {
	if c == nil || c.Update == nil || c.Update.CallbackQuery == nil {
		return nil
	}
	cb := c.Update.CallbackQuery
	matches := auditCallbackPattern.FindStringSubmatch(cb.Data)
	if len(matches) != 4 {
		return nil
	}
	c.StopPropagation()

	action := matches[1]
	targetChatID, err1 := strconv.ParseInt(matches[2], 10, 64)
	targetID, err2 := strconv.ParseInt(matches[3], 10, 64)
	if err1 != nil || err2 != nil {
		return nil
	}

	msg, _ := cb.Message.(*tgbot.Message)
	if svc.cfg.AuditChatID == 0 || msg == nil || msg.Chat == nil || msg.Chat.ID != svc.cfg.AuditChatID ||
		!hasAuditButton(msg, cb.Data) || cb.From == nil ||
		!svc.isOperatorOrGroupAdmin(ctx, targetChatID, cb.From.ID, true) {
		_, _ = c.Bot.AnswerCallbackQuery(ctx, &tgbot.AnswerCallbackQueryParams{
			CallbackQueryID: cb.ID,
			Text:            "无权限操作该审计记录",
			ShowAlert:       true,
		})
		return nil
	}

	operator := cb.From.FirstName
	if cb.From.Username != "" {
		operator = "@" + cb.From.Username
	}

	var statusSuffix string
	applied := true
	var err error
	switch action {
	case "unban", "unmute", "trust":
		if action == "unban" {
			applied, err = c.Bot.UnbanChatMember(ctx, &tgbot.UnbanChatMemberParams{
				ChatID:       targetChatID,
				UserID:       targetID,
				OnlyIfBanned: true,
			})
		} else if action == "unmute" {
			// Telegram lifts per-member restrictions when all permissions are
			// true, so the member goes back to the group's default permissions.
			applied, err = c.Bot.RestrictChatMember(ctx, &tgbot.RestrictChatMemberParams{
				ChatID: targetChatID,
				UserID: targetID,
				Permissions: tgbot.ChatPermissions{
					CanSendMessages: true, CanSendAudios: true, CanSendDocuments: true,
					CanSendPhotos: true, CanSendVideos: true, CanSendVideoNotes: true,
					CanSendVoiceNotes: true, CanSendPolls: true, CanSendOtherMessages: true,
					CanAddWebPagePreviews: true, CanReactToMessages: true, CanEditTag: true,
					CanChangeInfo: true, CanInviteUsers: true, CanPinMessages: true, CanManageTopics: true,
				},
				UseIndependentChatPermissions: true,
			})
		}
		if err == nil && applied {
			err = svc.store.SetWhitelisted(targetChatID, targetID, true)
		}
		statusSuffix = fmt.Sprintf("\n\n✅ <b>已加入信任白名单</b>（操作人：%s）", EscapeHTML(operator))
	case "unbanchat", "allowchat":
		if action == "unbanchat" {
			applied, err = c.Bot.UnbanChatSenderChat(ctx, &tgbot.UnbanChatSenderChatParams{
				ChatID:       targetChatID,
				SenderChatID: targetID,
			})
		}
		if err == nil && applied {
			err = svc.store.AllowSenderChat(targetChatID, targetID)
		}
		statusSuffix = fmt.Sprintf("\n\n✅ <b>已将该频道身份加白</b>（操作人：%s）", EscapeHTML(operator))
	case "keep":
		statusSuffix = fmt.Sprintf("\n\n🔒 <b>已确认维持拦截</b>（复核人：%s）", EscapeHTML(operator))
	}

	if err == nil && !applied {
		err = fmt.Errorf("Telegram did not confirm audit action %s", action)
	}
	if err == nil && action != "keep" {
		svc.store.RecordUnban(targetChatID)
		err = svc.store.Flush()
	}
	if err != nil {
		_, _ = c.Bot.AnswerCallbackQuery(ctx, &tgbot.AnswerCallbackQueryParams{
			CallbackQueryID: cb.ID,
			Text:            "操作未完成，请查看日志后重试",
			ShowAlert:       true,
		})
		return err
	}
	_, editErr := c.Bot.EditMessageText(ctx, &tgbot.EditMessageTextParams{
		ChatID:             msg.Chat.ID,
		MessageID:          msg.MessageID,
		Text:               EscapeHTML(msg.Text) + statusSuffix,
		ParseMode:          "HTML",
		LinkPreviewOptions: tgbot.LinkPreviewOptions{IsDisabled: true},
		ReplyMarkup:        tgbot.InlineKeyboardMarkup{InlineKeyboard: [][]tgbot.InlineKeyboardButton{}},
	})
	_, err = c.Bot.AnswerCallbackQuery(ctx, &tgbot.AnswerCallbackQueryParams{
		CallbackQueryID: cb.ID,
		Text:            "操作已生效",
	})
	if editErr != nil {
		return editErr
	}
	return err
}

func hasAuditButton(msg *tgbot.Message, data string) bool {
	if msg.ReplyMarkup != nil {
		for _, row := range msg.ReplyMarkup.InlineKeyboard {
			for _, button := range row {
				if button.CallbackData == data {
					return true
				}
			}
		}
	}
	return false
}

func (svc *Service) isOperatorOrGroupAdmin(ctx context.Context, chatID, userID int64, requireRestrict bool) bool {
	if svc.cfg.OwnerIDs[userID] {
		return true
	}
	member, err := svc.bot.GetChatMember(ctx, &tgbot.GetChatMemberParams{
		ChatID: chatID,
		UserID: userID,
	})
	if err != nil {
		return false
	}
	switch member := member.(type) {
	case *tgbot.ChatMemberOwner:
		return true
	case *tgbot.ChatMemberAdministrator:
		return !requireRestrict || member.CanRestrictMembers
	default:
		return false
	}
}

func (svc *Service) resolveChatMeta(ctx context.Context, chatID int64) (cachedChatMeta, error) {
	now := time.Now()
	svc.metaMu.RLock()
	cached, ok := svc.chatMeta[chatID]
	svc.metaMu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		return cached, nil
	}

	full, err := svc.bot.GetChat(ctx, &tgbot.GetChatParams{ChatID: chatID})
	if err != nil {
		return cachedChatMeta{}, fmt.Errorf("read group metadata: %w", err)
	}
	admins, err := svc.bot.GetChatAdministrators(ctx, &tgbot.GetChatAdministratorsParams{ChatID: chatID})
	if err != nil {
		return cachedChatMeta{}, fmt.Errorf("read group administrators: %w", err)
	}
	meta := cachedChatMeta{
		linkedChatID: full.LinkedChatID,
		admins:       make(map[int64]bool),
		expiresAt:    now.Add(chatMetaCacheTTL),
	}
	for _, member := range admins {
		switch typed := member.(type) {
		case *tgbot.ChatMemberOwner:
			if typed.User != nil {
				meta.admins[typed.User.ID] = true
			}
		case *tgbot.ChatMemberAdministrator:
			if typed.User != nil {
				meta.admins[typed.User.ID] = true
			}
		}
	}

	svc.metaMu.Lock()
	svc.chatMeta[chatID] = meta
	svc.metaMu.Unlock()
	return meta, nil
}

func isPureServiceEvent(msg *tgbot.Message) bool {
	if msg == nil {
		return true
	}
	if msg.Text != "" || msg.Caption != "" || msg.ExternalReply != nil || msg.Story != nil ||
		msg.ReplyToStory != nil || len(msg.Photo) > 0 || msg.Video != nil || msg.Document != nil ||
		msg.Animation != nil || msg.Sticker != nil || msg.Audio != nil || msg.Voice != nil ||
		msg.Contact != nil || msg.Poll != nil {
		return false
	}
	return len(msg.NewChatMembers) > 0 || msg.LeftChatMember != nil || msg.NewChatTitle != "" ||
		len(msg.NewChatPhoto) > 0 || msg.DeleteChatPhoto || msg.GroupChatCreated ||
		msg.SupergroupChatCreated || msg.ChannelChatCreated || msg.PinnedMessage != nil
}
