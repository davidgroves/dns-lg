package observability

import (
	"context"
	"encoding/json"
	"math/rand"
	"net/http"
	"os"
	"sync"
	"time"
)

type ctxKey struct{}

// Collector gathers wide-event fields for one HTTP request (Morrell-style).
type Collector struct {
	mu     sync.Mutex
	Fields map[string]any
	start  time.Time
}

func NewCollector() *Collector {
	return &Collector{
		Fields: make(map[string]any),
		start:  time.Now(),
	}
}

func WithCollector(ctx context.Context, c *Collector) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

func FromContext(ctx context.Context) *Collector {
	c, _ := ctx.Value(ctxKey{}).(*Collector)
	return c
}

func (c *Collector) Set(key string, v any) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Fields[key] = v
}

func (c *Collector) Merge(m map[string]any) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range m {
		c.Fields[k] = v
	}
}

type WideEmitter struct {
	SampleRate    int
	MainAttr      bool
	ServiceName   string
	Version       string
	Environment   string
	InstanceID    string
}

func NewWideEmitter(sampleRate int, mainAttr bool, serviceName, version, env string) *WideEmitter {
	inst, _ := os.Hostname()
	return &WideEmitter{
		SampleRate:   sampleRate,
		MainAttr:     mainAttr,
		ServiceName:  serviceName,
		Version:      version,
		Environment:  env,
		InstanceID:   inst,
	}
}

func (e *WideEmitter) ShouldSample() bool {
	if e == nil || e.SampleRate <= 1 {
		return true
	}
	return rand.Intn(e.SampleRate) == 0
}

// Emit writes one NDJSON line (via slog JSON) for the completed request.
func (e *WideEmitter) Emit(c *Collector, r *http.Request, status int, extra map[string]any) {
	if e == nil || c == nil {
		return
	}
	c.mu.Lock()
	fields := make(map[string]any, len(c.Fields)+32)
	for k, v := range c.Fields {
		fields[k] = v
	}
	c.mu.Unlock()

	durationMs := float64(time.Since(c.start).Nanoseconds()) / 1e6
	fields["duration_ms"] = durationMs
	fields["http.response.status_code"] = status
	fields["error"] = status >= 400
	if r != nil {
		fields["http.request.method"] = r.Method
		fields["url.path"] = r.URL.Path
		if e.MainAttr {
			fields["main"] = true
		}
	}
	fields["service.name"] = e.ServiceName
	if e.Version != "" {
		fields["service.version"] = e.Version
	}
	if e.Environment != "" {
		fields["service.environment"] = e.Environment
	}
	fields["instance.id"] = e.InstanceID
	if e.SampleRate > 1 {
		fields["sample_rate"] = e.SampleRate
	}
	for k, v := range extra {
		fields[k] = v
	}
	if tid, ok := fields["http.request.id"].(string); ok && tid != "" {
		fields["trace.trace_id"] = tid
	}

	line, err := json.Marshal(fields)
	if err != nil {
		return
	}
	_, _ = os.Stdout.Write(append(line, '\n'))
}
