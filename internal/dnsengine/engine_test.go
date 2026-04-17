package dnsengine

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestParseQType(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want uint16
	}{
		{"A", 1},
		{"AAAA", 28},
		{"TYPE65", 65},
	} {
		got, _, err := parseQType(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("%q: got %d err %v want %d", tc.in, got, err, tc.want)
		}
	}
}

func TestValidProtocol(t *testing.T) {
	for _, p := range []Protocol{ProtocolUDP, ProtocolTCP, ProtocolAuto, ProtocolDoH, ProtocolDoT, ProtocolDoQ} {
		if !ValidProtocol(p) {
			t.Fatalf("expected valid: %q", p)
		}
	}
	if ValidProtocol("bogus") {
		t.Fatal("expected invalid protocol")
	}
	if ValidProtocol("") {
		t.Fatal("empty protocol should be invalid here (callers normalize to auto first)")
	}
}

func TestExecute_invalidProtocol(t *testing.T) {
	ctx := context.Background()
	_, err := Execute(ctx, QueryInput{
		Name:     "example.com",
		Type:     "A",
		Class:    "IN",
		Protocol: "bogus",
		Timeout:  time.Second,
		Server:   "127.0.0.1",
		Port:     53,
	})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestExecuteDoH_rejectsHTTPURL(t *testing.T) {
	ctx := context.Background()
	_, err := Execute(ctx, QueryInput{
		Name:     "example.com",
		Type:     "A",
		Class:    "IN",
		Protocol: ProtocolDoH,
		Timeout:  time.Second,
		Server:   "http://127.0.0.1/dns-query",
		Port:     443,
	})
	if err == nil {
		t.Fatal("expected error for non-https URL")
	}
}

func TestExecuteDoH_mockTLSServer(t *testing.T) {
	ans := new(dns.Msg)
	ans.SetReply(new(dns.Msg))
	ans.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: dns.Fqdn("example.com."), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(1, 2, 3, 4).To4(),
		},
	}
	pack, err := ans.Pack()
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pack)
	}))
	defer srv.Close()

	prev := dohHTTPClient
	dohHTTPClient = srv.Client()
	defer func() { dohHTTPClient = prev }()

	ctx := context.Background()
	out, err := Execute(ctx, QueryInput{
		Name:     "example.com",
		Type:     "A",
		Class:    "IN",
		Protocol: ProtocolDoH,
		Timeout:  5 * time.Second,
		Server:   srv.URL + "/dns-query",
		Port:     443,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.ProtocolUsed != "doh" {
		t.Fatalf("protocol_used %q", out.ProtocolUsed)
	}
	if len(out.Answer) != 1 {
		t.Fatalf("answers: %+v", out.Answer)
	}
}

func TestExecuteDoH_badContentType(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("nope"))
	}))
	defer srv.Close()

	prev := dohHTTPClient
	dohHTTPClient = srv.Client()
	defer func() { dohHTTPClient = prev }()

	ctx := context.Background()
	_, err := Execute(ctx, QueryInput{
		Name:     "example.com",
		Type:     "A",
		Class:    "IN",
		Protocol: ProtocolDoH,
		Timeout:  5 * time.Second,
		Server:   srv.URL + "/dns-query",
		Port:     443,
	})
	if err == nil {
		t.Fatal("expected Content-Type error")
	}
}

// DoT and DoQ are not covered here (live resolver + TLS/QUIC); use the API against configured resolvers to validate.
