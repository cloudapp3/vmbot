package detector

import (
	"context"
	"fmt"
	"strings"

	"github.com/cloudapp3/tgbot"
)

// Rule codes identify which detection stage caught a spam message.
const (
	RuleExternalReply    = "external_reply"
	RuleSenderChat       = "sender_chat"
	RuleForwardedStory   = "story_forward"
	RuleHiddenLink       = "hidden_text_link"
	RuleNewcomerLink     = "newcomer_invite_link"
	RuleAdKeyword        = "ad_keyword"
	RuleCASBan           = "cas_blacklist"
	RuleProfileBioFunnel = "profile_bio_channel"
)

// ProfileInspector fetches cached user profile details (via Bot.GetChat) and CAS status.
type ProfileInspector interface {
	CheckCAS(ctx context.Context, userID int64) (bool, error)
	FetchUserProfile(ctx context.Context, userID int64) (*tgbot.ChatFullInfo, error)
}

// Input represents one group message under evaluation for an untrusted sender.
type Input struct {
	Message                      *tgbot.Message
	LinkedChatID                 int64
	ApprovedMessages             int
	CASEnabled                   bool
	BioCheckEnabled              bool
	BlockPersonalChannelFirstMsg bool
}

// Verdict describes the outcome of running the detection cascade.
type Verdict struct {
	Spam     bool
	Rule     string
	Reason   string
	Evidence string
}

var defaultCompactMessageKeywords = []string{
	"看我简介",
	"看主页置顶",
	"点我头像看",
	"点击头像看",
	"看我头像简介",
	"个人简介有惊喜",
	"免费带单",
	"稳赚不赔",
	"日赚千元",
	"跑分兼职",
	"u商收u",
	"高价收u",
	"代实名",
	"裸聊",
	"约炮同城",
	"同城上门",
	"迷药",
	"checkmybio",
	"linkinbio",
	"clickmyprofile",
	"guaranteedprofit",
	"pumpchannel",
}

var defaultCompactBioKeywords = []string{
	"福利群",
	"资源群",
	"吃瓜群",
	"同城约",
	"十八禁",
	"博彩",
	"百家乐",
	"合约带单",
	"返佣",
	"跑分",
	"洗u",
	"代付",
	"双向联系",
	"私信领",
	"onlyfans",
	"vipchannel",
	"cryptosignal",
	"18plus",
}

// Detector evaluates untrusted group messages across L0 structural and L1 profile layers.
type Detector struct {
	compactMessageKeywords []string
	compactBioKeywords     []string
}

// New constructs a Detector with built-in 2026 grey-industry patterns plus extra keywords.
func New(extraKeywords []string) *Detector {
	msgKw := append([]string(nil), defaultCompactMessageKeywords...)
	bioKw := append([]string(nil), defaultCompactBioKeywords...)
	for _, raw := range extraKeywords {
		compacted := CompactText(NormalizeText(raw))
		if compacted != "" {
			msgKw = append(msgKw, compacted)
			bioKw = append(bioKw, compacted)
		}
	}
	return &Detector{
		compactMessageKeywords: msgKw,
		compactBioKeywords:     bioKw,
	}
}

// Evaluate inspects an untrusted member's message and returns a Verdict.
func (d *Detector) Evaluate(ctx context.Context, in Input, inspector ProfileInspector) Verdict {
	msg := in.Message
	if msg == nil || msg.Chat == nil {
		return Verdict{}
	}

	// L0-1: Unapproved channel persona (SenderChat spoofing).
	if msg.SenderChat != nil {
		if msg.SenderChat.ID != msg.Chat.ID && (in.LinkedChatID == 0 || msg.SenderChat.ID != in.LinkedChatID) {
			return Verdict{
				Spam:     true,
				Rule:     RuleSenderChat,
				Reason:   "unapproved channel identity posting in group",
				Evidence: formatChatLabel(msg.SenderChat),
			}
		}
	}

	// L0-2: Cross-channel / external reply quote widget spam (Bot API ExternalReply).
	if msg.ExternalReply != nil {
		if !isSameOrLinkedExternalReply(msg.ExternalReply, msg.Chat.ID, in.LinkedChatID) {
			return Verdict{
				Spam:     true,
				Rule:     RuleExternalReply,
				Reason:   "untrusted member attached cross-channel external_reply widget",
				Evidence: describeExternalOrigin(msg.ExternalReply),
			}
		}
	}

	// L0-3: Forwarded or quoted external Story card.
	if msg.Story != nil && (msg.Story.Chat == nil || (msg.Story.Chat.ID != msg.Chat.ID && msg.Story.Chat.ID != in.LinkedChatID)) {
		return Verdict{
			Spam:     true,
			Rule:     RuleForwardedStory,
			Reason:   "untrusted member forwarded external story",
			Evidence: formatChatLabel(msg.Story.Chat),
		}
	}
	if msg.ReplyToStory != nil && (msg.ReplyToStory.Chat == nil || (msg.ReplyToStory.Chat.ID != msg.Chat.ID && msg.ReplyToStory.Chat.ID != in.LinkedChatID)) {
		return Verdict{
			Spam:     true,
			Rule:     RuleForwardedStory,
			Reason:   "untrusted member replied to external story",
			Evidence: formatChatLabel(msg.ReplyToStory.Chat),
		}
	}

	// Combine Text, Caption, and Quote text for content & entity checks.
	rawContent := joinNonEmpty(msg.Text, msg.Caption, quoteText(msg.Quote))
	entities := append([]tgbot.MessageEntity(nil), msg.Entities...)
	entities = append(entities, msg.CaptionEntities...)
	if msg.Quote != nil {
		entities = append(entities, msg.Quote.Entities...)
	}

	// L0-4: Disguised text_link entities or first-message Telegram invite funnels.
	for _, ent := range entities {
		switch ent.Type {
		case "text_link":
			if strings.TrimSpace(ent.URL) != "" {
				return Verdict{
					Spam:     true,
					Rule:     RuleHiddenLink,
					Reason:   "untrusted member used disguised text_link entity",
					Evidence: ent.URL,
				}
			}
		case "url":
			if in.ApprovedMessages == 0 && containsTelegramInvite(rawContent) {
				return Verdict{
					Spam:     true,
					Rule:     RuleNewcomerLink,
					Reason:   "first-time speaker posted Telegram invite link",
					Evidence: truncateRunes(rawContent, 120),
				}
			}
		}
	}

	normalized := NormalizeText(rawContent)
	compacted := CompactText(normalized)
	if in.ApprovedMessages == 0 && containsTelegramInvite(normalized) {
		return Verdict{
			Spam:     true,
			Rule:     RuleNewcomerLink,
			Reason:   "first-time speaker posted Telegram invite link",
			Evidence: truncateRunes(rawContent, 120),
		}
	}

	// L0-5: Obfuscation-resistant ad & bio-funnel keywords.
	for _, kw := range d.compactMessageKeywords {
		if kw != "" && strings.Contains(compacted, kw) {
			return Verdict{
				Spam:     true,
				Rule:     RuleAdKeyword,
				Reason:   fmt.Sprintf("matched ad/funnel keyword %q", kw),
				Evidence: truncateRunes(rawContent, 120),
			}
		}
	}

	if msg.From == nil || inspector == nil {
		return Verdict{}
	}

	// L1-1: Combot Anti-Spam (CAS) cloud blacklist check.
	if in.CASEnabled {
		if banned, err := inspector.CheckCAS(ctx, msg.From.ID); err == nil && banned {
			return Verdict{
				Spam:     true,
				Rule:     RuleCASBan,
				Reason:   "user ID listed in Combot Anti-Spam (CAS)",
				Evidence: fmt.Sprintf("user_id=%d", msg.From.ID),
			}
		}
	}

	// L1-2: Newcomer profile Bio & linked PersonalChat channel inspection via GetChat.
	if in.BioCheckEnabled {
		if profile, err := inspector.FetchUserProfile(ctx, msg.From.ID); err == nil && profile != nil {
			if verdict := d.evaluateProfile(profile, in); verdict.Spam {
				return verdict
			}
		}
	}

	return Verdict{}
}

func (d *Detector) evaluateProfile(profile *tgbot.ChatFullInfo, in Input) Verdict {
	bioRaw := strings.TrimSpace(profile.Bio)
	bioNorm := NormalizeText(bioRaw)
	bioCompact := CompactText(bioNorm)

	for _, kw := range d.compactBioKeywords {
		if kw != "" && strings.Contains(bioCompact, kw) {
			return Verdict{
				Spam:     true,
				Rule:     RuleProfileBioFunnel,
				Reason:   fmt.Sprintf("newcomer bio matched promo keyword %q", kw),
				Evidence: truncateRunes(bioRaw, 120),
			}
		}
	}

	if containsTelegramInvite(bioNorm) {
		return Verdict{
			Spam:     true,
			Rule:     RuleProfileBioFunnel,
			Reason:   "newcomer bio contains Telegram channel/invite link",
			Evidence: truncateRunes(bioRaw, 120),
		}
	}

	if profile.PersonalChat != nil && in.BlockPersonalChannelFirstMsg && in.ApprovedMessages == 0 {
		chanTitle := strings.TrimSpace(profile.PersonalChat.Title)
		titleCompact := CompactText(NormalizeText(chanTitle))
		for _, kw := range d.compactBioKeywords {
			if kw != "" && strings.Contains(titleCompact, kw) {
				return Verdict{
					Spam:     true,
					Rule:     RuleProfileBioFunnel,
					Reason:   fmt.Sprintf("newcomer PersonalChat title matched promo keyword %q", kw),
					Evidence: formatChatLabel(profile.PersonalChat),
				}
			}
		}
		if bioRaw != "" && (strings.Contains(bioNorm, "@") || strings.Contains(bioNorm, "http") || strings.Contains(bioCompact, "置顶") || strings.Contains(bioCompact, "频道")) {
			return Verdict{
				Spam:     true,
				Rule:     RuleProfileBioFunnel,
				Reason:   "newcomer mounts PersonalChat channel with funnel bio",
				Evidence: fmt.Sprintf("%s | bio: %s", formatChatLabel(profile.PersonalChat), truncateRunes(bioRaw, 80)),
			}
		}
	}

	return Verdict{}
}

func isSameOrLinkedExternalReply(ext *tgbot.ExternalReplyInfo, chatID, linkedChatID int64) bool {
	if ext == nil {
		return true
	}
	if ext.Chat != nil && (ext.Chat.ID == chatID || (linkedChatID != 0 && ext.Chat.ID == linkedChatID)) {
		return true
	}
	switch origin := ext.Origin.(type) {
	case *tgbot.MessageOriginChannel:
		if origin.Chat != nil && (origin.Chat.ID == chatID || (linkedChatID != 0 && origin.Chat.ID == linkedChatID)) {
			return true
		}
	case *tgbot.MessageOriginChat:
		if origin.SenderChat != nil && (origin.SenderChat.ID == chatID || (linkedChatID != 0 && origin.SenderChat.ID == linkedChatID)) {
			return true
		}
	}
	return false
}

func describeExternalOrigin(ext *tgbot.ExternalReplyInfo) string {
	if ext == nil {
		return ""
	}
	if ext.Chat != nil {
		return formatChatLabel(ext.Chat)
	}
	switch origin := ext.Origin.(type) {
	case *tgbot.MessageOriginChannel:
		return "channel:" + formatChatLabel(origin.Chat)
	case *tgbot.MessageOriginChat:
		return "chat:" + formatChatLabel(origin.SenderChat)
	case *tgbot.MessageOriginHiddenUser:
		return "hidden_user:" + origin.SenderUserName
	case *tgbot.MessageOriginUser:
		if origin.SenderUser != nil {
			return fmt.Sprintf("user:%d(%s)", origin.SenderUser.ID, origin.SenderUser.FirstName)
		}
	}
	return "external_origin"
}

func formatChatLabel(chat *tgbot.Chat) string {
	if chat == nil {
		return "unknown"
	}
	if chat.Username != "" {
		return fmt.Sprintf("@%s (%d)", chat.Username, chat.ID)
	}
	if chat.Title != "" {
		return fmt.Sprintf("%s (%d)", chat.Title, chat.ID)
	}
	return fmt.Sprintf("%d", chat.ID)
}

func containsTelegramInvite(norm string) bool {
	for _, needle := range []string{"t.me/+", "t.me/joinchat/", "telegram.me/+", "telegram.me/joinchat/", "tg://join"} {
		if strings.Contains(norm, needle) {
			return true
		}
	}
	return false
}

func quoteText(q *tgbot.TextQuote) string {
	if q == nil {
		return ""
	}
	return q.Text
}

func joinNonEmpty(parts ...string) string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return strings.Join(out, "\n")
}

func truncateRunes(s string, max int) string {
	runes := []rune(strings.TrimSpace(s))
	if len(runes) <= max {
		return string(runes)
	}
	return string(runes[:max]) + "…"
}
