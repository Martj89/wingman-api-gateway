package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	t.Setenv("LISTEN_ADDR", ":"+srv.URL[strings.LastIndex(srv.URL, ":")+1:])

	if err := healthcheck(); err != nil {
		t.Fatalf("gesund gemeldet als Fehler: %v", err)
	}
	status = http.StatusServiceUnavailable
	if err := healthcheck(); err == nil {
		t.Fatal("503 nicht erkannt")
	}
	srv.Close()
	if err := healthcheck(); err == nil {
		t.Fatal("nicht erreichbarer Dienst nicht erkannt")
	}
}

func TestPortOf(t *testing.T) {
	for in, want := range map[string]string{":8080": ":8080", "0.0.0.0:9000": ":9000", "[::]:7000": ":7000", "8081": ":8081"} {
		if got := portOf(in); got != want {
			t.Errorf("portOf(%q) = %q, erwartet %q", in, got, want)
		}
	}
}
