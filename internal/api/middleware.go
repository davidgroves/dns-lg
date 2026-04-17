package api

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"

	"dns-lg/internal/observability"
)

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(status int) {
	w.code = status
	w.ResponseWriter.WriteHeader(status)
}

// WideEventMiddleware emits one NDJSON wide event per HTTP request after completion.
func WideEventMiddleware(we *observability.WideEmitter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if we == nil {
				next.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == "/health" || r.URL.Path == "/metrics" || strings.HasSuffix(r.URL.Path, "/metrics") {
				next.ServeHTTP(w, r)
				return
			}
			c := observability.NewCollector()
			ctx := observability.WithCollector(r.Context(), c)
			sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
			next.ServeHTTP(sw, r.WithContext(ctx))
			if !we.ShouldSample() {
				return
			}
			extra := map[string]any{}
			if rid := r.Header.Get("X-Request-ID"); rid != "" {
				extra["http.request.id"] = rid
			}
			we.Emit(c, r, sw.code, extra)
		})
	}
}

// RequestIDMiddleware sets X-Request-ID if absent.
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Request-ID") == "" {
			var b [16]byte
			_, _ = rand.Read(b[:])
			r.Header.Set("X-Request-ID", hex.EncodeToString(b[:]))
		}
		next.ServeHTTP(w, r)
	})
}
