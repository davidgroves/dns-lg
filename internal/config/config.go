package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server         ServerConfig         `yaml:"server"`
	Auth           AuthConfig           `yaml:"auth"`
	Limits         LimitsConfig         `yaml:"limits"`
	Observability  ObservabilityConfig  `yaml:"observability"`
	Resolvers      []ResolverConfig     `yaml:"resolvers"`
	Hub            HubConfig            `yaml:"hub"`
}

type ServerConfig struct {
	Listen        string `yaml:"listen"`
	MetricsListen string `yaml:"metrics_listen"`
	LogLevel      string `yaml:"log_level"`
}

type AuthConfig struct {
	Enabled           bool     `yaml:"enabled"`
	Issuer            string   `yaml:"issuer"`
	Audience          string   `yaml:"audience"`
	Audiences         []string `yaml:"audiences"`
	InternalGroupID   string   `yaml:"internal_group_id"`
	JWKSCacheMinutes  int      `yaml:"jwks_cache_minutes"`
}

type LimitsConfig struct {
	MaxTimeoutMs             int `yaml:"max_timeout_ms"`
	MaxConcurrentQueries     int `yaml:"max_concurrent_queries"`
	RateLimitRPMPerSubject   int `yaml:"rate_limit_rpm_per_subject"`
	MaxResolversPerRequest   int `yaml:"max_resolvers_per_request"`
	MaxVantagesPerHubRequest int `yaml:"max_vantages_per_hub_request"`
}

type ObservabilityConfig struct {
	LogFormat   string           `yaml:"log_format"`
	MetricsPath string           `yaml:"metrics_path"`
	WideEvents  WideEventsConfig `yaml:"wide_events"`
}

type WideEventsConfig struct {
	SampleRate          int  `yaml:"sample_rate"`
	EmitMainAttribute   bool `yaml:"emit_main_attribute"`
	RedactQname         bool `yaml:"redact_qname"`
}

type ResolverConfig struct {
	ID            string   `yaml:"id"`
	Label         string   `yaml:"label"`
	UIGroup       string   `yaml:"ui_group,omitempty"`       // merge multiple transports into one UI row (same value = same group)
	GroupLabel    string   `yaml:"group_label,omitempty"`    // title for that merged row (any member may set it)
	Address       string   `yaml:"address"`
	Port          int      `yaml:"port"`
	Visibility    string   `yaml:"visibility"`
	Tags          []string `yaml:"tags,omitempty"`
	Protocols     []string `yaml:"protocols,omitempty"`       // allowed API protocol values; omitted = infer from address
	TLSServerName string   `yaml:"tls_server_name,omitempty"` // SNI for DoT/DoQ when address is an IP literal
}

// HubConfig enables a BFF that fans out to regional dns-lg instances (different egress).
// When hub.enabled is true, resolvers may be empty if this process only serves hub routes.
type HubConfig struct {
	Enabled                    bool            `yaml:"enabled"`
	UpstreamTimeoutMs          int             `yaml:"upstream_timeout_ms"`
	ExposeBaseURLsInCatalog    bool            `yaml:"expose_base_urls_in_catalog"`
	Sites                      []HubSiteConfig `yaml:"sites"`
}

type HubSiteConfig struct {
	ID                  string `yaml:"id"`
	Label               string `yaml:"label"`
	BaseURL             string `yaml:"base_url"`
	UpstreamBearerEnv   string `yaml:"upstream_bearer_env"`
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var c Config
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) validate() error {
	if c.Server.Listen == "" {
		c.Server.Listen = ":8080"
	}
	if c.Limits.MaxTimeoutMs <= 0 {
		c.Limits.MaxTimeoutMs = 5000
	}
	if c.Limits.MaxConcurrentQueries <= 0 {
		c.Limits.MaxConcurrentQueries = 100
	}
	if c.Limits.RateLimitRPMPerSubject <= 0 {
		c.Limits.RateLimitRPMPerSubject = 120
	}
	if c.Limits.MaxResolversPerRequest <= 0 {
		c.Limits.MaxResolversPerRequest = 32
	}
	if c.Limits.MaxVantagesPerHubRequest <= 0 {
		c.Limits.MaxVantagesPerHubRequest = 16
	}
	if c.Observability.MetricsPath == "" {
		c.Observability.MetricsPath = "/metrics"
	}
	if c.Observability.WideEvents.SampleRate <= 0 {
		c.Observability.WideEvents.SampleRate = 1
	}
	if c.Auth.JWKSCacheMinutes <= 0 {
		c.Auth.JWKSCacheMinutes = 60
	}
	if c.Auth.Enabled {
		if c.Auth.Issuer == "" || (c.Auth.Audience == "" && len(c.Auth.Audiences) == 0) {
			return fmt.Errorf("auth.enabled requires issuer and audience (or audiences)")
		}
	}
	hubOn := c.Hub.Enabled && len(c.Hub.Sites) > 0
	if len(c.Resolvers) == 0 && !hubOn {
		return fmt.Errorf("at least one resolver is required (or enable hub with hub.sites)")
	}
	if c.Hub.Enabled && len(c.Hub.Sites) == 0 {
		return fmt.Errorf("hub.enabled requires at least one hub.sites entry")
	}
	if err := c.validateHub(); err != nil {
		return err
	}
	if len(c.Resolvers) == 0 {
		return nil
	}
	ids := map[string]struct{}{}
	for i := range c.Resolvers {
		r := &c.Resolvers[i]
		if r.ID == "" {
			return fmt.Errorf("resolver[%d]: id is required", i)
		}
		if _, dup := ids[r.ID]; dup {
			return fmt.Errorf("duplicate resolver id %q", r.ID)
		}
		ids[r.ID] = struct{}{}
		if r.Label == "" {
			r.Label = r.ID
		}
		if r.Address == "" {
			return fmt.Errorf("resolver %q: address is required", r.ID)
		}
		if err := r.normalizeResolver(); err != nil {
			return fmt.Errorf("resolver %q: %w", r.ID, err)
		}
		switch r.Visibility {
		case "", "public":
			r.Visibility = "public"
		case "authenticated", "internal":
		default:
			return fmt.Errorf("resolver %q: invalid visibility %q", r.ID, r.Visibility)
		}
	}
	return nil
}

func (c *Config) validateHub() error {
	if !c.Hub.Enabled {
		return nil
	}
	if c.Hub.UpstreamTimeoutMs <= 0 {
		c.Hub.UpstreamTimeoutMs = 10000
	}
	seen := map[string]struct{}{}
	for i := range c.Hub.Sites {
		s := &c.Hub.Sites[i]
		if strings.TrimSpace(s.ID) == "" {
			return fmt.Errorf("hub.sites[%d]: id is required", i)
		}
		if _, dup := seen[s.ID]; dup {
			return fmt.Errorf("hub: duplicate site id %q", s.ID)
		}
		seen[s.ID] = struct{}{}
		u := strings.TrimSpace(s.BaseURL)
		if u == "" {
			return fmt.Errorf("hub site %q: base_url is required", s.ID)
		}
		s.BaseURL = strings.TrimRight(u, "/")
		if s.Label == "" {
			s.Label = s.ID
		}
	}
	return nil
}

var allowedResolverProtocols = map[string]bool{
	"udp": true, "tcp": true, "auto": true, "doh": true, "dot": true, "doq": true,
}

func normalizeProtocolToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "https" {
		return "doh"
	}
	return s
}

// EffectiveProtocols returns allowed query protocols for this resolver (lowercase, deduped).
func (r *ResolverConfig) EffectiveProtocols() []string {
	addr := strings.TrimSpace(r.Address)
	lower := strings.ToLower(addr)
	if len(r.Protocols) == 0 {
		if strings.HasPrefix(lower, "https://") {
			return []string{"doh"}
		}
		return []string{"udp", "tcp", "auto"}
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(r.Protocols))
	for _, p := range r.Protocols {
		p = normalizeProtocolToken(p)
		if p == "" {
			continue
		}
		if !allowedResolverProtocols[p] {
			continue // validate catches unknowns
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func (r *ResolverConfig) normalizeResolver() error {
	r.TLSServerName = strings.TrimSpace(r.TLSServerName)
	eff, err := r.parseAndValidateProtocols()
	if err != nil {
		return err
	}
	if err := r.validateAddressProtocolsConsistency(eff); err != nil {
		return err
	}
	if r.Port <= 0 {
		if err := r.applyDefaultPort(eff); err != nil {
			return err
		}
	}
	return nil
}

func (r *ResolverConfig) parseAndValidateProtocols() ([]string, error) {
	addr := strings.TrimSpace(r.Address)
	lower := strings.ToLower(addr)
	if len(r.Protocols) == 0 {
		if strings.HasPrefix(lower, "https://") {
			return []string{"doh"}, nil
		}
		return []string{"udp", "tcp", "auto"}, nil
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(r.Protocols))
	for i, p := range r.Protocols {
		p = normalizeProtocolToken(p)
		if p == "" {
			return nil, fmt.Errorf("protocols[%d]: empty", i)
		}
		if !allowedResolverProtocols[p] {
			return nil, fmt.Errorf("protocols[%d]: unknown %q (allowed: udp, tcp, auto, doh, dot, doq, https)", i, p)
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

func (r *ResolverConfig) validateAddressProtocolsConsistency(eff []string) error {
	lower := strings.ToLower(strings.TrimSpace(r.Address))
	isHTTPS := strings.HasPrefix(lower, "https://")
	hasDoH := false
	hasOther := false
	for _, p := range eff {
		if p == "doh" {
			hasDoH = true
		} else {
			hasOther = true
		}
	}
	if isHTTPS && hasOther {
		return fmt.Errorf("https address allows only doh (set protocols: [doh] or omit protocols)")
	}
	if !isHTTPS && hasDoH {
		return fmt.Errorf("doh protocol requires an https:// address")
	}
	return nil
}

func (r *ResolverConfig) applyDefaultPort(eff []string) error {
	lower := strings.ToLower(strings.TrimSpace(r.Address))
	isHTTPS := strings.HasPrefix(lower, "https://")
	if isHTTPS {
		r.Port = 443
		return nil
	}
	hasPlain := false
	hasEnc := false
	for _, p := range eff {
		switch p {
		case "udp", "tcp", "auto":
			hasPlain = true
		case "dot", "doq":
			hasEnc = true
		}
	}
	if hasPlain && hasEnc {
		return fmt.Errorf("mixed plain DNS (udp/tcp/auto) and dot/doq on one resolver require an explicit port")
	}
	if exclusivelyDotOrDoQ(eff) {
		r.Port = 853
		return nil
	}
	r.Port = 53
	return nil
}

func exclusivelyDotOrDoQ(eff []string) bool {
	if len(eff) == 0 {
		return false
	}
	for _, p := range eff {
		if p != "dot" && p != "doq" {
			return false
		}
	}
	return true
}

func (c *Config) AudiencesList() []string {
	if len(c.Auth.Audiences) > 0 {
		return c.Auth.Audiences
	}
	if c.Auth.Audience != "" {
		return []string{c.Auth.Audience}
	}
	return nil
}

func (c *Config) JWKSCacheDuration() time.Duration {
	return time.Duration(c.Auth.JWKSCacheMinutes) * time.Minute
}
