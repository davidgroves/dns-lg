// Package hub implements a BFF that fans out DNS queries to regional dns-lg APIs (distinct egress).
package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"dns-lg/internal/auth"
	"dns-lg/internal/config"
	"dns-lg/internal/problem"
	"dns-lg/internal/ratelimit"
)

// Hub forwards catalog and query requests to configured regional sites.
type Hub struct {
	cfg    *config.Config
	client *http.Client
	rl     *ratelimit.PerKey
	keyer  func(*http.Request, *auth.State) string
	ix     map[string]*config.HubSiteConfig
}

// New builds a hub. keyer must return the same rate-limit key as the main API (e.g. subject+ip).
func New(cfg *config.Config, rl *ratelimit.PerKey, keyer func(*http.Request, *auth.State) string) *Hub {
	to := time.Duration(cfg.Hub.UpstreamTimeoutMs) * time.Millisecond
	if to <= 0 {
		to = 10 * time.Second
	}
	ix := make(map[string]*config.HubSiteConfig)
	for i := range cfg.Hub.Sites {
		s := &cfg.Hub.Sites[i]
		ix[s.ID] = s
	}
	return &Hub{
		cfg: cfg,
		client: &http.Client{
			Timeout: to,
		},
		rl:    rl,
		keyer: keyer,
		ix:    ix,
	}
}

type catalogSite struct {
	ID         string          `json:"id"`
	Label      string          `json:"label"`
	BaseURL    string          `json:"base_url,omitempty"`
	OK         bool            `json:"ok"`
	Error      string          `json:"error,omitempty"`
	Resolvers  json.RawMessage `json:"resolvers,omitempty"`
}

// HandleCatalog GET /vantages/catalog — parallel fetch of each site's /api/v1/resolvers.
func (h *Hub) HandleCatalog(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var mu sync.Mutex
	out := make([]catalogSite, len(h.cfg.Hub.Sites))
	eg, ctx := errgroup.WithContext(ctx)
	for i := range h.cfg.Hub.Sites {
		i := i
		site := &h.cfg.Hub.Sites[i]
		eg.Go(func() error {
			raw, err := h.fetchUpstream(ctx, r, site, http.MethodGet, "/api/v1/resolvers", nil)
			mu.Lock()
			defer mu.Unlock()
			cs := catalogSite{
				ID:    site.ID,
				Label: site.Label,
				OK:    err == nil && len(raw) > 0,
			}
			if h.cfg.Hub.ExposeBaseURLsInCatalog {
				cs.BaseURL = site.BaseURL
			}
			if err != nil {
				cs.Error = err.Error()
				out[i] = cs
				return nil
			}
			var wrap struct {
				Resolvers json.RawMessage `json:"resolvers"`
			}
			if err := json.Unmarshal(raw, &wrap); err != nil {
				cs.Error = "invalid JSON from upstream: " + err.Error()
				out[i] = cs
				return nil
			}
			cs.Resolvers = wrap.Resolvers
			out[i] = cs
			return nil
		})
	}
	_ = eg.Wait()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"sites": out})
}

type vantageQueryBody struct {
	VantageIDs   []string `json:"vantage_ids"`
	ResolverIDs  []string `json:"resolver_ids"`
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Class        string   `json:"class"`
	Protocol     string   `json:"protocol"`
	TimeoutMs    int      `json:"timeout_ms"`
	EDNSUDPSize  uint16   `json:"edns_udp_size"`
	IncludeDig   bool     `json:"include_dig_text"`
	CD           bool     `json:"cd"`
}

type vantageSiteResult struct {
	ID      string          `json:"id"`
	Label   string          `json:"label"`
	Error   string          `json:"error,omitempty"`
	Results json.RawMessage `json:"results,omitempty"`
}

// HandleQuery POST /vantages/query — rate-limited once; parallel POST to each regional /api/v1/query.
func (h *Hub) HandleQuery(w http.ResponseWriter, r *http.Request) {
	st := auth.FromContext(r.Context())
	if !h.rl.Allow(h.keyer(r, st)) {
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/rate-limit",
			Title:  "Too Many Requests",
			Status: http.StatusTooManyRequests,
			Detail: "Rate limit exceeded",
			Code:   "rate-limited",
		})
		return
	}

	var body vantageQueryBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/bad-json",
			Title:  "Bad Request",
			Status: http.StatusBadRequest,
			Detail: "Invalid JSON body",
			Code:   "bad-json",
		})
		return
	}

	maxV := h.cfg.Limits.MaxVantagesPerHubRequest
	maxR := h.cfg.Limits.MaxResolversPerRequest

	vids := dedupeStrings(body.VantageIDs)
	rids := dedupeStrings(body.ResolverIDs)
	if len(vids) == 0 {
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/validation",
			Title:  "Bad Request",
			Status: http.StatusBadRequest,
			Detail: "vantage_ids is required",
			Code:   "validation",
		})
		return
	}
	if len(rids) == 0 {
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/validation",
			Title:  "Bad Request",
			Status: http.StatusBadRequest,
			Detail: "resolver_ids is required",
			Code:   "validation",
		})
		return
	}
	if len(vids) > maxV {
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/validation",
			Title:  "Bad Request",
			Status: http.StatusBadRequest,
			Detail: fmt.Sprintf("at most %d vantages per hub request", maxV),
			Code:   "validation",
		})
		return
	}
	if len(rids) > maxR {
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/validation",
			Title:  "Bad Request",
			Status: http.StatusBadRequest,
			Detail: fmt.Sprintf("at most %d resolvers per hub request", maxR),
			Code:   "validation",
		})
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/validation",
			Title:  "Bad Request",
			Status: http.StatusBadRequest,
			Detail: "name is required",
			Code:   "validation",
		})
		return
	}

	upBody := map[string]any{
		"resolver_ids":       rids,
		"name":               body.Name,
		"type":               body.Type,
		"class":              body.Class,
		"protocol":           body.Protocol,
		"timeout_ms":         body.TimeoutMs,
		"edns_udp_size":      body.EDNSUDPSize,
		"include_dig_text":   body.IncludeDig,
		"cd":                 body.CD,
	}
	payload, err := json.Marshal(upBody)
	if err != nil {
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/validation",
			Title:  "Bad Request",
			Status: http.StatusBadRequest,
			Detail: err.Error(),
			Code:   "validation",
		})
		return
	}

	ctx := r.Context()
	out := make([]vantageSiteResult, len(vids))
	eg, ctx := errgroup.WithContext(ctx)
	for i, vid := range vids {
		i, vid := i, vid
		site := h.ix[vid]
		if site == nil {
			out[i] = vantageSiteResult{ID: vid, Label: vid, Error: "unknown vantage id"}
			continue
		}
		siteCfg := site
		eg.Go(func() error {
			raw, err := h.fetchUpstream(ctx, r, siteCfg, http.MethodPost, "/api/v1/query", payload)
			if err != nil {
				out[i] = vantageSiteResult{ID: siteCfg.ID, Label: siteCfg.Label, Error: err.Error()}
				return nil
			}
			var wrap struct {
				Results json.RawMessage `json:"results"`
			}
			if err := json.Unmarshal(raw, &wrap); err != nil {
				out[i] = vantageSiteResult{ID: siteCfg.ID, Label: siteCfg.Label, Error: "invalid JSON from upstream: " + err.Error()}
				return nil
			}
			out[i] = vantageSiteResult{ID: siteCfg.ID, Label: siteCfg.Label, Results: wrap.Results}
			return nil
		})
	}
	_ = eg.Wait()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"sites": out})
}

func dedupeStrings(in []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func (h *Hub) fetchUpstream(ctx context.Context, incoming *http.Request, site *config.HubSiteConfig, method, path string, body []byte) ([]byte, error) {
	u := site.BaseURL + path
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	authz := upstreamAuth(incoming, site)
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	if rid := incoming.Header.Get("X-Request-ID"); rid != "" {
		req.Header.Set("X-Request-ID", rid)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("upstream %s returned %d: %s", site.ID, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func upstreamAuth(incoming *http.Request, site *config.HubSiteConfig) string {
	env := strings.TrimSpace(site.UpstreamBearerEnv)
	if env != "" {
		tok := strings.TrimSpace(osGetenv(env))
		if tok != "" {
			if strings.HasPrefix(strings.ToLower(tok), "bearer ") {
				return tok
			}
			return "Bearer " + tok
		}
	}
	return strings.TrimSpace(incoming.Header.Get("Authorization"))
}

func osGetenv(k string) string { return os.Getenv(k) }
