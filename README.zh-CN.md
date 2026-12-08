# vmbot

[English](./README.md) | [简体中文](./README.zh-CN.md)

基于 [`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot) 构建的**免进群验证码、单二进制、零外部杂项依赖**的 Telegram 群组反灰产 / 反广告机器人（姊妹 Rust SDK：[`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs)）。

传统的算术/按钮验证码只能挡住低级机器号，不仅体验极差，还完全拦不住“真人买号进群潜伏，随后发送**跨频道引用挂件、看我简介引流、频道马甲代发、快拍转发、先发你好再编辑成链接**”的 2026 新型灰产水军。`vmbot` 直接利用 Bot API 10.x 强类型协议字段做毫秒级结构拦截，群内静默秒删零刷屏，常驻内存不到 20 MB。

## 核心能力

- **零打扰信任阶梯（No-Captcha Trust Ladder）**：不弹任何进群验证码。群管理员与本群官方关联频道自动豁免；普通群友正常发言满 `5` 条（`TRUST_THRESHOLD` 可调）自动晋升白名单，后续发言零延迟直通。
- **专治 2026 五大新型灰产绕过手法**：
  - **跨频道引用挂件秒杀（`external_reply`）**：正文只发一个“👍/同意”但顶部挂载外部黄赌毒/卖课频道引用块，毫秒级识别秒删（自动放行本群自身关联频道的通知引用）。
  - **新人主页 `Bio` 与个人绑定频道（`personal_chat`）核验**：对未转正新人通过 `GetChat`（带内存 TTL 缓存）检查个人简介引流词、邀请链接及挂载的推广频道。
  - **陌生频道马甲（`sender_chat`）与外部快拍（`story`）拦截**：自动封禁非本群绑定的频道代发身份（`BanChatSenderChat`）与外部 Story 名片转发。
  - **零宽字符/全角混淆清洗与 `edited_message` 防篡改**：自动剥离零宽字符、全角英文与标点拆词（如 `看·我·简·介`），拦截伪装超链接（`text_link`），并实时复检编辑后的消息。
  - **CAS 云端黑名单联防**：内置带缓存的 Combot Anti-Spam 查询，网络抖动自动降级放行、绝不卡群。
- **群内静默秒删 + 私聊一键误杀恢复**：不在群里发任何“已封禁某某”刷屏提示；拦截详情与原文快照统一推送至群主私聊或专属审计群，点一下 **`✅ 误杀解封并加白`** 即可自动解封并永久信任。
- **纯静态单二进制（`CGO_ENABLED=0`）**：除 `cloudapp3/tgbot` 外仅使用 Go 标准库，内置原子写入本地状态快照，同时支持长轮询（无公网 IP 即可跑）与 `AckAfterEnqueue` 有界背压 Webhook 模式。

## 30 秒快速上手

1. 在 `@BotFather` 创建机器人，发送 `/setprivacy` 选择 `Disable`（关闭隐私模式以便检查群内非命令消息）。
2. 将机器人拉入群组，设为管理员并勾选 **删除消息** 与 **封禁用户** 权限。
3. 编译并启动：

```bash
git clone https://github.com/cloudapp3/vmbot.git
cd vmbot
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o vmbot ./cmd/vmbot

export BOT_TOKEN="123456789:你的机器人TOKEN"
export AUDIT_CHAT_ID="你的个人Telegram数字ID或审计群ID"
./vmbot
```

## 极简自建部署

`vmbot` 编译后只有一个几 MB 的静态二进制文件，托管几十个活跃群常驻内存也不到 20 MB，随便一台年付 `$10` 左右的轻量小鸡就能稳稳跑满。如果你正在挑便宜好用的自建服务器，可以直接参考 **[VPSHub 实时补货与实测跑分广场](https://vpshub.bestcheapvps.org)**。

仓库内已附带加固版 [`deploy/vmbot.service`](./deploy/vmbot.service)（限制 64M 内存上限与只读系统目录）及多阶段 [`Dockerfile`](./Dockerfile)。

## 常用管理指令

- `/status` — 查看当前群组的信任阈值与检测模块开关状态。
- `/stats` — 查看累计静默拦截统计、命中规则分布与已晋升白名单人数。
- `/trust` — 在群内回复某人消息发送 `/trust`（或私聊发送 `/trust <群ID> <用户ID>`），立即将其加入信任白名单。

## 技术底座

- **[`cloudapp3/tgbot`](https://github.com/cloudapp3/tgbot)** — 零第三方运行时依赖的强类型 Go Telegram Bot API 10.3+ SDK（提供多态联合体解码、`ext` 优先级路由组、有界并发队列与 `tgbottest` 离线集成测试服务器）。
- **[`cloudapp3/tgbot-rs`](https://github.com/cloudapp3/tgbot-rs)** — 同源协议流水线生成的 Rust 版 Telegram Bot API SDK。

## 开源协议

MIT
