package ratelimit

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// PerKey enforces a simple per-key token bucket (requests per minute).
type PerKey struct {
	mu       sync.Mutex
	limiters map[string]*rate.Limiter
	rpm      int
}

func New(rpm int) *PerKey {
	if rpm <= 0 {
		rpm = 60
	}
	return &PerKey{
		limiters: make(map[string]*rate.Limiter),
		rpm:      rpm,
	}
}

func (p *PerKey) Allow(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	lim, ok := p.limiters[key]
	if !ok {
		interval := time.Minute / time.Duration(p.rpm)
		if interval < time.Millisecond {
			interval = time.Millisecond
		}
		lim = rate.NewLimiter(rate.Every(interval), min(p.rpm, 60))
		p.limiters[key] = lim
	}
	return lim.Allow()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
