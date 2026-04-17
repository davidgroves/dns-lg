package dnsengine

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// dohHTTPClient, when non-nil (e.g. in tests), is used instead of a default client.
var dohHTTPClient *http.Client

func exchangeDoH(ctx context.Context, in QueryInput, msg *dns.Msg, start time.Time, wrapType, wrapClass bool) (*QueryResult, error) {
	rawURL := strings.TrimSpace(in.Server)
	if rawURL == "" {
		return nil, fmt.Errorf("doh: resolver address (HTTPS URL) is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("doh: parse url: %w", err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("doh: URL scheme must be https, got %q", u.Scheme)
	}

	payload, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("doh: pack query: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("doh: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	client := dohHTTPClient
	if client == nil {
		client = &http.Client{Timeout: in.Timeout}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("doh: request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, fmt.Errorf("doh: read body: %w", err)
	}
	if len(body) > dns.MaxMsgSize {
		return nil, fmt.Errorf("doh: response body too large")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: HTTP status %s", resp.Status)
	}
	ct := resp.Header.Get("Content-Type")
	if !strings.Contains(strings.ToLower(ct), "application/dns-message") {
		return nil, fmt.Errorf("doh: unexpected Content-Type %q", ct)
	}

	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, fmt.Errorf("doh: unpack response: %w", err)
	}

	res := &QueryResult{}
	fillResult(res, r, start, "doh", false, wrapType, wrapClass)
	return res, nil
}
