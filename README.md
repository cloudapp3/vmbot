# vmbot

[English](./README.md) | [简体中文](./README.zh-CN.md)

A zero-captcha, single-binary Telegram group anti-spam and anti-ad bot written in Go, built on [`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot) (sibling Rust SDK: [`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs)).

Most group captcha bots annoy legitimate members at the door while missing human-farmed spam accounts that join quietly and post **2026 grey-industry bypasses**: cross-channel `external_reply` quote widgets, *"check my bio / pinned channel"* profile funnels, channel-persona (`sender_chat`) spoofing, forwarded `story` promos, and bait-and-switch message edits. `vmbot` catches these silently in under a millisecond—with zero third-party dependencies beyond `tgbot` and under 20 MB of RAM.

## Why vmbot?

- **No Join Captchas (Progressive Trust Ladder)** — New members build trust automatically after `N` clean messages (default `5`). Trusted members and admins bypass checks completely.
- **Blocks 2026 Telegram Bot API 10.x Spam Vectors**:
  - **Cross-channel quote widgets (`external_reply`)**: Catches `👍` / one-word replies carrying external gambling, crypto, or adult channel quote blocks while exempting your group's own linked broadcast channel.
  - **Profile Bio & `personal_chat` funnels**: Inspects untrusted newcomers via `GetChat` (cached in memory) to stop *"check my bio"* accounts mounting promotional personal channels.
  - **Channel persona (`sender_chat`) & `story` forwards**: Blocks unauthorized channel identities and external story cards.
  - **Obfuscation-resistant text & `edited_message` guard**: Strips zero-width/control characters, normalizes full-width ASCII, blocks disguised `text_link` entities, and re-checks edited messages.
  - **Combot Anti-Spam (CAS) integration**: Built-in TTL-cached `api.cas.chat` lookup that fails open on network blips.
- **Silent in Group, Actionable in Private** — Deletes spam silently without polluting your group chat, and pushes structured HTML audit cards to your private chat or admin log group with a 1-click **Unban & Trust** inline button.
- **Single Static Binary (`CGO_ENABLED=0`)** — Pure Go standard library + `cloudapp3/tgbot`, atomic local JSON snapshot storage, supporting both Long Polling and `AckAfterEnqueue` (`503` backpressure) Webhooks.

## Quick Start

1. Create a bot with `@BotFather` and disable Group Privacy (`/setprivacy` -> `Disable`) so the bot can inspect non-command messages.
2. Add the bot to your Telegram group as an administrator with **Delete messages** and **Ban users** permissions.
3. Build and run:

```bash
git clone https://github.com/cloudapp3/vmbot.git
cd vmbot
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o vmbot ./cmd/vmbot

export BOT_TOKEN="123456789:YOUR_TOKEN"
export AUDIT_CHAT_ID="YOUR_TELEGRAM_USER_ID"
./vmbot
```

## Lightweight Self-Hosting

`vmbot` compiles to a single static binary and uses less than 20 MB of memory even across dozens of active groups—any entry-level `$10/year` Linux VPS can host it alongside other services. For live stock and benchmarked low-cost VPS options, check **[VPSHub](https://vpshub.bestcheapvps.org)**.

Systemd unit and distroless container templates are included under [`deploy/vmbot.service`](./deploy/vmbot.service) and [`Dockerfile`](./Dockerfile).

## Admin Commands

- `/status` — Show active enforcement mode and enabled detectors.
- `/stats` — Show cumulative silent interceptions broken down by rule and trusted member count.
- `/trust` — Reply `/trust` to a member's message in a group (or `/trust <chat_id> <user_id>` in private) to whitelist them immediately.

## Powered By

- **[`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)** — Zero-dependency, strongly typed Go SDK for Telegram Bot API 10.3+ (`ext` priority groups, `AckAfterEnqueue` backpressure webhooks, union decoding, and `tgbottest` offline integration tests).
- **[`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs)** — Sibling Rust Telegram Bot API SDK generated from the same specification pipeline.

## License

MIT
