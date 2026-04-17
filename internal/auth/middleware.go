package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"dns-lg/internal/config"
	"dns-lg/internal/observability"
	"dns-lg/internal/problem"
)

type OIDCVerifier struct {
	verifier        *oidc.IDTokenVerifier
	audiences       []string
	internalGroupID string
}

func NewOIDCVerifier(ctx context.Context, cfg *config.Config) (*OIDCVerifier, error) {
	if !cfg.Auth.Enabled {
		return nil, nil
	}
	provider, err := oidc.NewProvider(ctx, cfg.Auth.Issuer)
	if err != nil {
		return nil, err
	}
	audiences := cfg.AudiencesList()
	oidcCfg := &oidc.Config{}
	if len(audiences) == 1 {
		oidcCfg.ClientID = audiences[0]
	} else {
		oidcCfg.SkipClientIDCheck = true
	}
	verifier := provider.Verifier(oidcCfg)
	return &OIDCVerifier{
		verifier:        verifier,
		audiences:       audiences,
		internalGroupID: cfg.Auth.InternalGroupID,
	}, nil
}

type entraClaims struct {
	Sub    string   `json:"sub"`
	Oid    string   `json:"oid"`
	Tid    string   `json:"tid"`
	Groups []string `json:"groups"`
}

func (v *OIDCVerifier) Verify(ctx context.Context, raw string) (*State, error) {
	if v == nil || v.verifier == nil {
		return &State{Anonymous: true, HasInternal: true}, nil
	}
	tok, err := v.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	if len(v.audiences) > 0 {
		if !audienceMatches(tok, v.audiences) {
			return nil, errors.New("audience mismatch")
		}
	}
	var c entraClaims
	if err := tok.Claims(&c); err != nil {
		return nil, err
	}
	st := &State{
		Subject:  c.Sub,
		ObjectID: c.Oid,
		TenantID: c.Tid,
		Groups:   c.Groups,
	}
	if v.internalGroupID == "" {
		st.HasInternal = true
	} else {
		for _, g := range c.Groups {
			if g == v.internalGroupID {
				st.HasInternal = true
				break
			}
		}
	}
	return st, nil
}

func audienceMatches(tok *oidc.IDToken, want []string) bool {
	var m map[string]any
	if err := tok.Claims(&m); err != nil {
		return false
	}
	raw, ok := m["aud"]
	if !ok {
		return len(want) == 0
	}
	switch v := raw.(type) {
	case string:
		for _, w := range want {
			if v == w {
				return true
			}
		}
	case []any:
		for _, x := range v {
			s, _ := x.(string)
			for _, w := range want {
				if s == w {
					return true
				}
			}
		}
	}
	return false
}

// Middleware enforces Bearer JWT when auth is enabled.
func Middleware(enabled bool, v *OIDCVerifier, metrics *observability.Metrics) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !enabled {
				next.ServeHTTP(w, r.WithContext(WithState(r.Context(), &State{Anonymous: true, HasInternal: true})))
				return
			}
			h := r.Header.Get("Authorization")
			if !strings.HasPrefix(strings.ToLower(h), "bearer ") {
				if metrics != nil {
					metrics.AuthFailures.Inc()
				}
				problem.Write(w, problem.Details{
					Type:   "https://dns-lg.example/problems/missing-token",
					Title:  "Unauthorized",
					Status: http.StatusUnauthorized,
					Detail: "Authorization: Bearer token required",
					Code:   "missing-bearer",
				})
				return
			}
			raw := strings.TrimSpace(strings.TrimPrefix(h[7:], " "))
			t0 := time.Now()
			st, err := v.Verify(r.Context(), raw)
			if c := observability.FromContext(r.Context()); c != nil {
				c.Set("auth.duration_ms", float64(time.Since(t0).Milliseconds()))
			}
			if err != nil {
				if metrics != nil {
					metrics.AuthFailures.Inc()
				}
				problem.Write(w, problem.Details{
					Type:   "https://dns-lg.example/problems/invalid-token",
					Title:  "Unauthorized",
					Status: http.StatusUnauthorized,
					Detail: "Invalid or expired token",
					Code:   "invalid-token",
				})
				return
			}
			next.ServeHTTP(w, r.WithContext(WithState(r.Context(), st)))
		})
	}
}

// WaitForVerifier blocks until OIDC provider metadata is reachable (startup).
func WaitForVerifier(ctx context.Context, cfg *config.Config) (*OIDCVerifier, error) {
	if !cfg.Auth.Enabled {
		return nil, nil
	}
	var last error
	for i := 0; i < 30; i++ {
		v, err := NewOIDCVerifier(ctx, cfg)
		if err == nil {
			return v, nil
		}
		last = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return nil, fmt.Errorf("oidc provider: %w", last)
}
