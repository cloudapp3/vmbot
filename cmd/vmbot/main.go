package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cloudapp3/tgbot"
	"github.com/cloudapp3/tgbot/ext"
	"github.com/cloudapp3/vmbot/internal/cas"
	"github.com/cloudapp3/vmbot/internal/config"
	"github.com/cloudapp3/vmbot/internal/guard"
	"github.com/cloudapp3/vmbot/internal/store"
)

func main() {
	os.Exit(run())
}

func run() int {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Load(os.Args[1:], os.Getenv)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		logger.Error("load configuration failed", "error", err)
		return 2
	}

	st, err := store.Open(cfg.StateFile, cfg.TrustThreshold)
	if err != nil {
		logger.Error("open state store failed", "path", cfg.StateFile, "error", err)
		return 1
	}
	defer func() {
		if flushErr := st.Flush(); flushErr != nil {
			logger.Warn("flush state store on shutdown failed", "error", flushErr)
		}
	}()

	botOpts := []tgbot.BotOption{
		tgbot.WithLogger(logger),
		tgbot.WithRetryPolicy(tgbot.RetryPolicyFunc(func(attempt tgbot.RetryAttempt) (bool, time.Duration) {
			// Limit automatic retries to idempotent lookups and moderation enforcement.
			switch attempt.Method {
			case "getMe", "getChat", "getChatAdministrators", "getChatMember", "deleteMessage", "banChatMember", "banChatSenderChat":
				return (tgbot.ExponentialRetryPolicy{
					MaxAttempts:  3,
					InitialDelay: 200 * time.Millisecond,
					MaxDelay:     3 * time.Second,
					Jitter:       0.2,
				}).ShouldRetry(attempt)
			default:
				return false, 0
			}
		})),
	}
	if cfg.APIURL != "" {
		botOpts = append(botOpts, tgbot.WithAPIURL(cfg.APIURL))
	}

	bot, err := tgbot.NewBot(cfg.BotToken, botOpts...)
	if err != nil {
		logger.Error("initialize telegram bot failed", "error", err)
		return 1
	}

	var casClient *cas.Client
	if cfg.CASEnabled {
		casClient = cas.NewClient(cfg.CASBaseURL, nil)
	}

	_, app, err := guard.NewService(cfg, bot, st, casClient, logger)
	if err != nil {
		logger.Error("initialize guard service failed", "error", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	allowedUpdates := []ext.UpdateType{
		ext.UpdateTypeMessage,
		ext.UpdateTypeEditedMessage,
		ext.UpdateTypeCallbackQuery,
	}

	if cfg.WebhookAddr == "" {
		logger.Info("starting vmbot in long-polling mode",
			"trust_threshold", cfg.TrustThreshold,
			"punish_action", cfg.PunishAction,
			"cas", cfg.CASEnabled,
			"bio_check", cfg.BioCheckEnabled,
			"workers", cfg.Workers,
		)
		if err := app.RunPolling(ctx, ext.WithPollingAllowedUpdates(allowedUpdates...)); err != nil {
			logger.Error("polling stopped with error", "error", err)
			return 1
		}
		return 0
	}

	if err := runWebhookServer(ctx, cfg, bot, app, allowedUpdates, logger); err != nil {
		logger.Error("webhook server exited with error", "error", err)
		return 1
	}
	return 0
}

func runWebhookServer(
	ctx context.Context,
	cfg config.Config,
	bot *tgbot.Bot,
	app *ext.Application,
	allowed []ext.UpdateType,
	logger *slog.Logger,
) error {
	dispatcher, err := ext.NewDispatcher(app)
	if err != nil {
		return err
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := dispatcher.Shutdown(shutdownCtx); err != nil {
			logger.Warn("dispatcher shutdown incomplete", "error", err)
		}
	}()

	if cfg.WebhookURL != "" {
		allowedNames := make([]string, 0, len(allowed))
		for _, item := range allowed {
			allowedNames = append(allowedNames, string(item))
		}
		if _, err := bot.SetWebhook(ctx, &tgbot.SetWebhookParams{
			URL:            cfg.WebhookURL,
			SecretToken:    cfg.WebhookSecret,
			AllowedUpdates: allowedNames,
		}); err != nil {
			return err
		}
		logger.Info("registered telegram webhook", "url", cfg.WebhookURL)
	}

	mux := http.NewServeMux()
	mux.Handle(cfg.WebhookPath, app.WebhookHandlerWithOptions(
		cfg.WebhookSecret,
		ext.AckAfterEnqueue,
		ext.WithWebhookDispatcher(dispatcher),
	))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	srv := &http.Server{
		Addr:              cfg.WebhookAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting vmbot webhook server", "addr", cfg.WebhookAddr, "path", cfg.WebhookPath)
		if serveErr := srv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case serveErr := <-errCh:
		return serveErr
	}
}
