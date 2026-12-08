package detector

import (
	"context"
	"testing"

	"github.com/cloudapp3/tgbot"
)

type stubInspector struct {
	casBanned bool
	profile   *tgbot.ChatFullInfo
}

func (s stubInspector) CheckCAS(context.Context, int64) (bool, error) {
	return s.casBanned, nil
}

func (s stubInspector) FetchUserProfile(context.Context, int64) (*tgbot.ChatFullInfo, error) {
	return s.profile, nil
}

func TestDetectorCatches2026GreyIndustryVectors(t *testing.T) {
	det := New([]string{"customScamWord"})
	groupChat := &tgbot.Chat{ID: -1001, Type: "supergroup", Title: "Go Developers"}
	user := &tgbot.User{ID: 777, FirstName: "Newcomer"}

	t.Run("cross-channel ExternalReply quote widget blocked, but linked channel allowed", func(t *testing.T) {
		spamMsg := &tgbot.Message{
			MessageID: 10,
			Chat:      groupChat,
			From:      user,
			Text:      "👍",
			ExternalReply: &tgbot.ExternalReplyInfo{
				Origin: &tgbot.MessageOriginChannel{
					Type: "channel",
					Chat: &tgbot.Chat{ID: -10099999, Title: "VIP Casino", Username: "vip_casino"},
				},
			},
		}
		v := det.Evaluate(context.Background(), Input{Message: spamMsg, LinkedChatID: -1002}, nil)
		if !v.Spam || v.Rule != RuleExternalReply {
			t.Fatalf("ExternalReply spam verdict = %+v, want RuleExternalReply", v)
		}

		legitLinked := &tgbot.Message{
			MessageID: 11,
			Chat:      groupChat,
			From:      user,
			Text:      "Great announcement!",
			ExternalReply: &tgbot.ExternalReplyInfo{
				Origin: &tgbot.MessageOriginChannel{
					Type: "channel",
					Chat: &tgbot.Chat{ID: -1002, Title: "Official Announcements"},
				},
			},
		}
		v2 := det.Evaluate(context.Background(), Input{Message: legitLinked, LinkedChatID: -1002}, nil)
		if v2.Spam {
			t.Fatalf("linked channel ExternalReply falsely flagged: %+v", v2)
		}
	})

	t.Run("zero-width and punctuation-obfuscated bio funnel text caught", func(t *testing.T) {
		msg := &tgbot.Message{
			MessageID: 12,
			Chat:      groupChat,
			From:      user,
			Text:      "兄弟们，看\u200b·我·\u200d简·介有好东西",
		}
		v := det.Evaluate(context.Background(), Input{Message: msg}, nil)
		if !v.Spam || v.Rule != RuleAdKeyword {
			t.Fatalf("obfuscated keyword verdict = %+v, want RuleAdKeyword", v)
		}
	})

	t.Run("innocent sticker/hello caught via GetChat Bio + PersonalChat funnel", func(t *testing.T) {
		msg := &tgbot.Message{
			MessageID: 13,
			Chat:      groupChat,
			From:      user,
			Text:      "大家好，初来乍到",
		}
		inspector := stubInspector{
			profile: &tgbot.ChatFullInfo{
				ID:  user.ID,
				Bio: "置顶频道领免费资源 @spam_funnel_chan",
				PersonalChat: &tgbot.Chat{
					ID:       -100888,
					Type:     "channel",
					Title:    "每日更新频道",
					Username: "spam_funnel_chan",
				},
			},
		}
		v := det.Evaluate(context.Background(), Input{
			Message:                      msg,
			ApprovedMessages:             0,
			BioCheckEnabled:              true,
			BlockPersonalChannelFirstMsg: true,
		}, inspector)
		if !v.Spam || v.Rule != RuleProfileBioFunnel {
			t.Fatalf("profile bio/PersonalChat verdict = %+v, want RuleProfileBioFunnel", v)
		}
	})

	t.Run("disguised text_link and Story forward caught", func(t *testing.T) {
		linkMsg := &tgbot.Message{
			MessageID: 14,
			Chat:      groupChat,
			From:      user,
			Text:      "click here",
			Entities:  []tgbot.MessageEntity{{Type: "text_link", Offset: 0, Length: 10, URL: "https://scam.example/airdrop"}},
		}
		if v := det.Evaluate(context.Background(), Input{Message: linkMsg}, nil); !v.Spam || v.Rule != RuleHiddenLink {
			t.Fatalf("hidden link verdict = %+v, want RuleHiddenLink", v)
		}

		storyMsg := &tgbot.Message{
			MessageID: 15,
			Chat:      groupChat,
			From:      user,
			Story:     &tgbot.Story{ID: 1, Chat: &tgbot.Chat{ID: -100777, Username: "promo_story"}},
		}
		if v := det.Evaluate(context.Background(), Input{Message: storyMsg}, nil); !v.Spam || v.Rule != RuleForwardedStory {
			t.Fatalf("story forward verdict = %+v, want RuleForwardedStory", v)
		}
	})
}
