package observability

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Metrics struct {
	reg              *prometheus.Registry
	QueriesTotal     *prometheus.CounterVec
	QueryDuration    *prometheus.HistogramVec
	QueriesInFlight  prometheus.Gauge
	AuthFailures     prometheus.Counter
	RateLimited      prometheus.Counter
}

func NewMetrics(reg *prometheus.Registry) *Metrics {
	factory := promauto.With(reg)
	return &Metrics{
		reg: reg,
		QueriesTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name: "dns_lg_queries_total",
			Help: "DNS queries executed via the looking glass API",
		}, []string{"resolver_id", "protocol", "rcode"}),
		QueryDuration: factory.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "dns_lg_query_duration_seconds",
			Help:    "End-to-end time for DNS query execution",
			Buckets: prometheus.ExponentialBuckets(0.001, 2, 16),
		}, []string{"resolver_id"}),
		QueriesInFlight: factory.NewGauge(prometheus.GaugeOpts{
			Name: "dns_lg_queries_in_flight",
			Help: "Concurrent DNS queries in progress",
		}),
		AuthFailures: factory.NewCounter(prometheus.CounterOpts{
			Name: "dns_lg_auth_failures_total",
			Help: "Rejected JWT authentications",
		}),
		RateLimited: factory.NewCounter(prometheus.CounterOpts{
			Name: "dns_lg_rate_limited_total",
			Help: "Requests rejected by rate limiter",
		}),
	}
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}
