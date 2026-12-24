// approval-gate는 제안 접수와 승인 버튼 전달을 HTTP로 받아 게이트를 돌리고, 승인 수가 찬 제안의
// 승인 문서를 폴더에 쓴다. 설정은 APPROVAL_ 환경 변수로 받는다(README.md).
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.opentelemetry.io/otel"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/approval/pgstore"
	"github.com/bot-loop/bot-approval/approval/sqlitestore"
	"github.com/bot-loop/bot-approval/botrecord"
	"github.com/bot-loop/bot-approval/internal/proposalapi"
	"github.com/bot-loop/bot-approval/internal/service"
	"github.com/bot-loop/bot-approval/signature"
	"github.com/bot-loop/bot-record/otelrecord"
)

// version은 -ldflags "-X main.version=<값>"으로 넣는다.
var version = "dev"

const (
	exitFailure = 1
	exitConfig  = 2

	shutdownTimeout = 15 * time.Second
	flushTimeout    = 5 * time.Second
)

// configError는 설정을 고쳐야 하는 오류다. 종료 코드 2.
type configError struct{ error }

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := run(ctx, log)
	stop()
	if err == nil {
		return
	}
	log.Error("approval-gate 종료", "err", err.Error())
	if _, ok := errors.AsType[configError](err); ok {
		os.Exit(exitConfig)
	}
	os.Exit(exitFailure)
}

func openStore(ctx context.Context, cfg service.Config, dsn string) (approval.StateStore, func() error, error) {
	if cfg.Store == service.StorePostgres {
		s, err := pgstore.Open(ctx, dsn)
		if err != nil {
			return nil, nil, err
		}
		return s, func() error { s.Close(); return nil }, nil
	}
	s, err := sqlitestore.Open(cfg.SQLitePath)
	if err != nil {
		return nil, nil, err
	}
	return s, s.Close, nil
}

// run은 설정, 설정 파일, 비밀값, 서명자, 저장소, 승인 문서 폴더, 기록기 순으로 만들고 마지막에 포트를 연다.
func run(ctx context.Context, log *slog.Logger) (err error) {
	version := version
	if version == "" {
		version = "dev"
	}
	cfg, err := service.LoadConfig()
	if err != nil {
		return configError{err}
	}
	files, err := service.LoadFiles(cfg.ActionsFile, cfg.RulesFile, cfg.UsersFile, cfg.OwnersFile)
	if err != nil {
		return configError{err}
	}
	secrets, err := cfg.LoadSecrets()
	if err != nil {
		return configError{err}
	}
	source, err := proposalapi.New(proposalapi.Config{
		BaseURL: cfg.ProposalAPIURL, Key: secrets.ProposalAPIKey, Roots: cfg.ProposalAPIRoots,
	})
	if err != nil {
		return configError{err}
	}
	signer, err := signature.New(signature.Config{
		KeyID: cfg.KeyID, Seed: secrets.Seed, MaxTTL: cfg.MaxTTL,
		Action: files.OrderParams(source.Detail), Actions: files.Actions,
	})
	if err != nil {
		return configError{err}
	}

	states, closeStore, err := openStore(ctx, cfg, secrets.DatabaseURL)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeStore()) }()
	delivery, err := service.NewDirDelivery(cfg.OutboxDir)
	if err != nil {
		return err
	}

	provider, err := otelrecord.NewProvider(ctx, otelrecord.ExportConfig{
		EndpointURL: cfg.OTLPTracesURL, ServiceName: "bot-approval", ServiceVersion: version,
	})
	if err != nil {
		return configError{err}
	}
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { log.Error("OTel 오류", "err", err.Error()) }))
	defer func() {
		flushCtx, cancel := context.WithTimeout(context.Background(), flushTimeout)
		defer cancel()
		err = errors.Join(err, provider.Shutdown(flushCtx))
	}()
	recorder, err := botrecord.New(botrecord.Config{
		Tracer: provider.Tracer("bot-approval"), Version: version,
		Errors: func(err error) { log.Error("기록 실패", "err", err.Error()) },
	})
	if err != nil {
		return err
	}

	handler, err := service.New(service.Deps{
		States: states, Source: source, Issues: source, Signer: signer, Files: files, Recorder: recorder,
		AppID: cfg.SlackAppID, CallerKeys: secrets.CallerKeys, Delivery: delivery, Log: log,
	})
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelError),
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(listener) }()
	log.Info("listening", "addr", listener.Addr().String(), "version", version,
		"store", cfg.Store, "key_id", signer.KeyID(), "public_key", signer.PublicKey())

	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
