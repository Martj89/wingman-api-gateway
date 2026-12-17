// Package app verbindet Gateway, Oberfläche und Gesundheitsprüfung zu einem Handler.
package app

import (
	"log/slog"
	"net/http"

	"github.com/Martj89/wingman-api-gateway/internal/config"
	"github.com/Martj89/wingman-api-gateway/internal/gateway"
	"github.com/Martj89/wingman-api-gateway/internal/store"
	"github.com/Martj89/wingman-api-gateway/internal/web"
)

func Handler(cfg *config.Config, st *store.Store, log *slog.Logger) (http.Handler, error) {
	ui, err := web.New(cfg, st, log)
	if err != nil {
		return nil, err
	}
	return handler(cfg, st, log, ui), nil
}

func handler(cfg *config.Config, st *store.Store, log *slog.Logger, ui *web.Server) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/v1/", gateway.New(cfg.UpstreamURL, cfg.UpstreamToken, st, log))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := st.Ping(r.Context()); err != nil {
			http.Error(w, "db", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})
	uiMux := http.NewServeMux()
	ui.Register(uiMux)
	mux.Handle("/", web.SecurityHeaders(uiMux))
	return mux
}
