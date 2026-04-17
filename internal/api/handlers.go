package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"dns-lg/internal/auth"
	"dns-lg/internal/config"
	"dns-lg/internal/dnsengine"
	"dns-lg/internal/hub"
	"dns-lg/internal/observability"
	"dns-lg/internal/problem"
	"dns-lg/internal/ratelimit"
	"github.com/go-chi/chi/v5"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"
)

type Server struct {
	cfg        *config.Config
	sem        *semaphore.Weighted
	rl         *ratelimit.PerKey
	metrics    *observability.Metrics
	wide       *observability.WideEmitter
	resolverIx map[string]*config.ResolverConfig
	hub        *hub.Hub
}

func NewServer(cfg *config.Config, m *observability.Metrics, w *observability.WideEmitter) *Server {
	ix := make(map[string]*config.ResolverConfig)
	for i := range cfg.Resolvers {
		ix[cfg.Resolvers[i].ID] = &cfg.Resolvers[i]
	}
	maxC := int64(cfg.Limits.MaxConcurrentQueries)
	if maxC <= 0 {
		maxC = 100
	}
	s := &Server{
		cfg:        cfg,
		sem:        semaphore.NewWeighted(maxC),
		rl:         ratelimit.New(cfg.Limits.RateLimitRPMPerSubject),
		metrics:    m,
		wide:       w,
		resolverIx: ix,
	}
	if cfg.Hub.Enabled {
		s.hub = hub.New(cfg, s.rl, func(r *http.Request, st *auth.State) string {
			return s.rateLimitKey(r, st)
		})
	}
	return s
}

type ResolverDTO struct {
	ID         string   `json:"id"`
	Label      string   `json:"label"`
	UIGroup    string   `json:"ui_group,omitempty"`
	GroupLabel string   `json:"group_label,omitempty"`
	Address    string   `json:"address"`
	Protocols  []string `json:"protocols"`
	Visibility string   `json:"visibility"`
	Tags       []string `json:"tags,omitempty"`
}

func (s *Server) visibleResolvers(st *auth.State) []ResolverDTO {
	out := make([]ResolverDTO, 0, len(s.cfg.Resolvers))
	for i := range s.cfg.Resolvers {
		r := &s.cfg.Resolvers[i]
		if !resolverVisible(r, st) {
			continue
		}
		eff := r.EffectiveProtocols()
		out = append(out, ResolverDTO{
			ID:         r.ID,
			Label:      r.Label,
			UIGroup:    strings.TrimSpace(r.UIGroup),
			GroupLabel: strings.TrimSpace(r.GroupLabel),
			Address:    r.Address,
			Protocols:  append([]string(nil), eff...),
			Visibility: r.Visibility,
			Tags:       append([]string(nil), r.Tags...),
		})
	}
	return out
}

func resolverVisible(r *config.ResolverConfig, st *auth.State) bool {
	if st == nil {
		return r.Visibility == "public"
	}
	if st.Anonymous {
		return true
	}
	switch r.Visibility {
	case "public":
		return true
	case "authenticated":
		return !st.Anonymous && st.Subject != ""
	case "internal":
		return st.HasInternal
	default:
		return false
	}
}

func (s *Server) canQueryResolver(r *config.ResolverConfig, st *auth.State) bool {
	return resolverVisible(r, st)
}

func (s *Server) rateLimitKey(r *http.Request, st *auth.State) string {
	ip := clientIP(r)
	if st != nil && st.Subject != "" {
		return "sub:" + st.Subject + "|ip:" + ip
	}
	return "ip:" + ip
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	if xr := r.Header.Get("X-Real-IP"); xr != "" {
		return strings.TrimSpace(xr)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) HandleResolvers(w http.ResponseWriter, r *http.Request) {
	st := auth.FromContext(r.Context())
	list := s.visibleResolvers(st)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"resolvers": list})
}

type queryBody struct {
	ResolverID  string   `json:"resolver_id"`
	ResolverIDs []string `json:"resolver_ids"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Class       string   `json:"class"`
	Protocol    string   `json:"protocol"`
	TimeoutMs   int      `json:"timeout_ms"`
	EDNSUDPSize uint16   `json:"edns_udp_size"`
	IncludeDig  bool     `json:"include_dig_text"`
	CD          bool     `json:"cd"`
}

type queryResultItem struct {
	ResolverID string                 `json:"resolver_id"`
	Label      string                 `json:"label"`
	Result     *dnsengine.QueryResult `json:"result,omitempty"`
	Error      string                 `json:"error,omitempty"`
}

func (s *Server) HandleQuery(w http.ResponseWriter, r *http.Request) {
	st := auth.FromContext(r.Context())
	col := observability.FromContext(r.Context())

	var body queryBody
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

	ids := body.ResolverIDs
	if body.ResolverID != "" {
		ids = append([]string{body.ResolverID}, ids...)
	}
	// dedupe
	seen := map[string]struct{}{}
	var uniq []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		uniq = append(uniq, id)
	}
	if len(uniq) == 0 {
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/validation",
			Title:  "Bad Request",
			Status: http.StatusBadRequest,
			Detail: "resolver_id or resolver_ids required",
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
	maxR := s.cfg.Limits.MaxResolversPerRequest
	if maxR <= 0 {
		maxR = 8
	}
	if len(uniq) > maxR {
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/validation",
			Title:  "Bad Request",
			Status: http.StatusBadRequest,
			Detail: fmt.Sprintf("at most %d resolvers per request", maxR),
			Code:   "validation",
		})
		return
	}

	if !s.rl.Allow(s.rateLimitKey(r, st)) {
		if s.metrics != nil {
			s.metrics.RateLimited.Inc()
		}
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/rate-limit",
			Title:  "Too Many Requests",
			Status: http.StatusTooManyRequests,
			Detail: "Rate limit exceeded",
			Code:   "rate-limited",
		})
		return
	}

	timeout := time.Duration(body.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(s.cfg.Limits.MaxTimeoutMs) * time.Millisecond
	}
	maxTO := time.Duration(s.cfg.Limits.MaxTimeoutMs) * time.Millisecond
	if timeout > maxTO {
		timeout = maxTO
	}

	proto := dnsengine.Protocol(strings.ToLower(strings.TrimSpace(body.Protocol)))
	if proto == "" {
		proto = dnsengine.ProtocolAuto
	}
	if !dnsengine.ValidProtocol(proto) {
		problem.Write(w, problem.Details{
			Type:   "https://dns-lg.example/problems/validation",
			Title:  "Bad Request",
			Status: http.StatusBadRequest,
			Detail: fmt.Sprintf("invalid protocol %q (allowed: udp, tcp, auto, doh, dot, doq)", strings.TrimSpace(body.Protocol)),
			Code:   "validation",
		})
		return
	}

	ctx := r.Context()
	results := make([]queryResultItem, len(uniq))
	var dnsMu sync.Mutex
	var dnsDurMs float64
	dnsAgg := map[string]any{
		"dns.resolver_count": len(uniq),
		"dns.qtype":          strings.TrimSpace(body.Type),
		"dns.qclass":         strings.TrimSpace(body.Class),
		"dns.protocol":       string(proto),
	}
	if s.cfg.Observability.WideEvents.RedactQname {
		dnsAgg["dns.qname"] = redactQname(body.Name)
	} else {
		dnsAgg["dns.qname"] = body.Name
	}

	eg, ctx := errgroup.WithContext(ctx)
	for i, rid := range uniq {
		i, rid := i, rid
		rc := s.resolverIx[rid]
		if rc == nil {
			results[i] = queryResultItem{ResolverID: rid, Error: "unknown resolver_id"}
			continue
		}
		if !s.canQueryResolver(rc, st) {
			results[i] = queryResultItem{ResolverID: rid, Label: rc.Label, Error: "forbidden for this user"}
			continue
		}
		if !resolverAcceptsRequestProtocol(rc, proto) {
			results[i] = queryResultItem{
				ResolverID: rid,
				Label:      rc.Label,
				Error:      fmt.Sprintf("protocol %q is not supported for this resolver (supported: %s)", string(proto), supportedProtocolsSummary(rc)),
			}
			continue
		}
		rcfg := rc
		eg.Go(func() error {
			if err := s.sem.Acquire(ctx, 1); err != nil {
				results[i] = queryResultItem{ResolverID: rid, Label: rcfg.Label, Error: "server shutting down"}
				return nil
			}
			defer s.sem.Release(1)
			if s.metrics != nil {
				s.metrics.QueriesInFlight.Inc()
				defer s.metrics.QueriesInFlight.Dec()
			}
			qin := dnsengine.QueryInput{
				Name:          body.Name,
				Type:          body.Type,
				Class:         body.Class,
				Protocol:      proto,
				Timeout:       timeout,
				UDPSize:       body.EDNSUDPSize,
				CD:            body.CD,
				Server:        rcfg.Address,
				Port:          rcfg.Port,
				TLSServerName: rcfg.TLSServerName,
			}
			t0 := time.Now()
			out, err := dnsengine.Execute(ctx, qin)
			if err != nil {
				results[i] = queryResultItem{ResolverID: rid, Label: rcfg.Label, Error: err.Error()}
				return nil
			}
			if !body.IncludeDig {
				out.DigText = ""
			}
			if s.metrics != nil {
				rcode := out.ResponseCode
				if rcode == "" {
					rcode = "UNKNOWN"
				}
				s.metrics.QueriesTotal.WithLabelValues(rid, out.ProtocolUsed, rcode).Inc()
				s.metrics.QueryDuration.WithLabelValues(rid).Observe(time.Since(t0).Seconds())
			}
			dnsMu.Lock()
			dnsDurMs += out.DurationMs
			dnsMu.Unlock()
			results[i] = queryResultItem{ResolverID: rid, Label: rcfg.Label, Result: out}
			return nil
		})
	}
	_ = eg.Wait()

	if col != nil {
		dnsAgg["dns_query.duration_ms"] = dnsDurMs
		col.Merge(dnsAgg)
		if st != nil {
			if st.Subject != "" {
				col.Set("user.id", st.Subject)
			}
			if st.TenantID != "" {
				col.Set("user.tenant_id", st.TenantID)
			}
			if st.Anonymous {
				col.Set("user.auth_method", "disabled")
			} else {
				col.Set("user.auth_method", "entra-jwt")
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
}

func redactQname(name string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(name))))
	return "sha256:" + hex.EncodeToString(h[:])
}

func HandleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// APIV1 mounts only /api/v1/* handlers (caller wraps with auth if needed).
func (s *Server) APIV1() chi.Router {
	r := chi.NewRouter()
	r.Get("/resolvers", s.HandleResolvers)
	r.Post("/query", s.HandleQuery)
	if s.hub != nil {
		r.Get("/vantages/catalog", s.hub.HandleCatalog)
		r.Post("/vantages/query", s.hub.HandleQuery)
	}
	return r
}
