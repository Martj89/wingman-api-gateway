// wingman-api-gateway: personal API keys for the Wingman platform.
//
//	/v1/*   gateway: validates the key and forwards to the platform with the
//	        owner's identity (X-Forwarded-User).
//	else    UI with OIDC login for managing keys.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Martj89/wingman-api-gateway/internal/app"
	"github.com/Martj89/wingman-api-gateway/internal/config"
	"github.com/Martj89/wingman-api-gateway/internal/keycloak"
	"github.com/Martj89/wingman-api-gateway/internal/store"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel()}))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		return healthcheck()
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := dropPrivileges(cfg.DBPath, log); err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	handler, err := app.Handler(cfg, st, log)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go maintenance(ctx, st, log)
	if cfg.SyncInterval > 0 {
		sy, err := keycloak.New(keycloak.Options{
			Issuer: cfg.OIDCIssuer, AdminURL: cfg.KeycloakAdminURL,
			ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret,
			Role: cfg.AccessRole, AdminRole: cfg.AdminRole, RequireRole: cfg.SyncRequireRole, RolesClaims: cfg.OIDCRolesClaims,
		}, st, log)
		if err != nil {
			return err
		}
		go sy.Run(ctx, cfg.SyncInterval)
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No write timeout: model responses can stream for minutes.
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("started", "listen", cfg.Listen, "public", cfg.PublicURL.String(), "upstream", cfg.UpstreamURL.String())

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

func maintenance(ctx context.Context, st *store.Store, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := st.Cleanup(ctx, 365*24*time.Hour); err != nil && ctx.Err() == nil {
			log.Warn("cleanup failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// healthcheck is called by the Docker HEALTHCHECK (the image has no shell).
func healthcheck() error {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	c := http.Client{Timeout: 3 * time.Second}
	res, err := c.Get("http://127.0.0.1" + portOf(addr) + "/healthz")
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New(res.Status)
	}
	return nil
}

func portOf(addr string) string {
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[i:]
		}
	}
	return ":" + addr
}

func logLevel() slog.Level {
	if os.Getenv("LOG_LEVEL") == "debug" {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}
