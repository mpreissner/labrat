// Command labrat is a lightweight patch and vulnerability manager for Proxmox labs.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mpreissner/labrat/internal/config"
	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/pve"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/store"
	"github.com/mpreissner/labrat/internal/vuln"
	"github.com/mpreissner/labrat/internal/web"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := st.FailStaleJobs(ctx); err != nil {
		return fmt.Errorf("recover jobs: %w", err)
	}
	if err := ensureAdminPassword(ctx, st, cfg.AdminPassword); err != nil {
		return err
	}

	var client *pve.Client
	if cfg.PVEConfigured() {
		client, err = pve.New(cfg.PVEURL, cfg.PVETokenID, cfg.PVETokenSecret, cfg.PVEInsecure, cfg.PVECAFile)
		if err != nil {
			return err
		}
	} else {
		slog.Warn("Proxmox API not configured: set LABRAT_PVE_URL, LABRAT_PVE_TOKEN_ID and LABRAT_PVE_TOKEN_SECRET")
	}

	rr, err := remote.NewRunner(client, cfg.SSHUser, cfg.SSHKeyFile, cfg.SSHKnownHosts, st)
	if err != nil {
		return err
	}
	slog.Info("SSH public key for PVE nodes", "key", rr.PublicKey())

	runner := patch.New(st, client, rr, vuln.New(st))
	runner.LLMKeyEnv = cfg.LLMAPIKey
	runner.Trivy = &containers.Matcher{Bin: cfg.TrivyBin, CacheDir: cfg.TrivyCacheDir()}
	runner.Registry = containers.NewChecker()
	runner.Registry.TagCache = st
	runner.ScanInterval = cfg.ScanInterval
	runner.RefreshAllExposure(ctx)
	runner.LoadSelf(ctx) // before Start, so recovered jobs obey the self guard
	runner.Start(ctx, cfg.Workers)
	go runner.Schedule(ctx, cfg.ScanInterval)

	srv, err := web.New(st, runner, client, rr, version)
	if err != nil {
		return err
	}
	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	errc := make(chan error, 1)
	go func() {
		slog.Info("labrat listening", "addr", cfg.Listen, "version", version)
		errc <- hs.ListenAndServe()
	}()

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		slog.Info("shutting down")
	}
	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = hs.Shutdown(sctx)
	stop()
	// Workers stop at their next job boundary; running jobs are failed as
	// stale on the next start if they do not finish.
	done := make(chan struct{})
	go func() { runner.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		slog.Warn("workers still busy; exiting")
	}
	return nil
}

// ensureAdminPassword applies LABRAT_ADMIN_PASSWORD when set, otherwise
// generates a one-time password on first start.
func ensureAdminPassword(ctx context.Context, st *store.Store, envPW string) error {
	if envPW != "" {
		if web.CheckAdminPassword(ctx, st, envPW) {
			return nil
		}
		slog.Info("admin password set from LABRAT_ADMIN_PASSWORD")
		return web.SetAdminPassword(ctx, st, envPW)
	}
	if st.Setting(ctx, "admin_password_hash") != "" {
		return nil
	}
	pw := web.RandomToken(12)
	if err := web.SetAdminPassword(ctx, st, pw); err != nil {
		return err
	}
	slog.Warn("generated initial admin password; change it in Settings", "password", pw)
	return nil
}
