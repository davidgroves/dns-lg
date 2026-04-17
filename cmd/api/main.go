package main

import (
	"context"
	_ "embed"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"dns-lg/internal/api"
	"dns-lg/internal/auth"
	"dns-lg/internal/config"
	"dns-lg/internal/observability"
)

//go:embed openapi.yaml
var openAPISpec []byte

func main() {
	configPath := flag.String("config", getenvDefault("CONFIG_PATH", "config.yaml"), "path to YAML config")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	verifier, err := auth.WaitForVerifier(ctx, cfg)
	if err != nil {
		log.Fatalf("oidc: %v", err)
	}

	reg := prometheus.NewRegistry()
	metrics := observability.NewMetrics(reg)
	version := getenvDefault("APP_VERSION", "dev")
	env := getenvDefault("APP_ENV", "development")
	we := observability.NewWideEmitter(
		cfg.Observability.WideEvents.SampleRate,
		cfg.Observability.WideEvents.EmitMainAttribute,
		"dns-lg-api",
		version,
		env,
	)

	srv := api.NewServer(cfg, metrics, we)

	root := chi.NewRouter()
	root.Use(api.RequestIDMiddleware)
	root.Use(api.WideEventMiddleware(we))
	root.Use(corsMiddleware())
	root.Get("/health", api.HandleHealth)
	root.Handle(cfg.Observability.MetricsPath, metrics.Handler())
	root.Get("/api/v1/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(openAPISpec)
	})

	root.Route("/api/v1", func(r chi.Router) {
		r.Use(auth.Middleware(cfg.Auth.Enabled, verifier, metrics))
		r.Mount("/", srv.APIV1())
	})

	addr := cfg.Server.Listen
	log.Printf("dns-lg-api listening on %s", addr)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           root,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	if ml := strings.TrimSpace(cfg.Server.MetricsListen); ml != "" && ml != addr {
		mux := http.NewServeMux()
		mux.Handle(cfg.Observability.MetricsPath, metrics.Handler())
		go func() {
			log.Printf("metrics listening on %s", ml)
			if err := http.ListenAndServe(ml, mux); err != nil {
				log.Printf("metrics server: %v", err)
			}
		}()
	}

	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("api server: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	shutdownCtx, shCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shCancel()
	_ = httpSrv.Shutdown(shutdownCtx)
}

func getenvDefault(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func corsMiddleware() func(http.Handler) http.Handler {
	raw := os.Getenv("CORS_ALLOWED_ORIGINS")
	origins := map[string]struct{}{}
	for _, o := range strings.Split(raw, ",") {
		o = strings.TrimSpace(o)
		if o != "" {
			origins[o] = struct{}{}
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if len(origins) > 0 && origin != "" {
				if _, ok := origins[origin]; ok {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			} else {
				// Dev default: allow any origin without credentials header
				if origin != "" {
					w.Header().Set("Access-Control-Allow-Origin", origin)
				}
			}
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-ID")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
