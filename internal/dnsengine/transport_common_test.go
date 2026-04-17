package dnsengine

import (
	"testing"

	"github.com/miekg/dns"
)

func TestBuildQueryMessage_CD(t *testing.T) {
	m := buildQueryMessage(dns.Fqdn("example.com"), dns.TypeA, dns.ClassINET, 1232, true)
	if !m.CheckingDisabled {
		t.Fatal("expected CheckingDisabled (CD) on query")
	}
	m2 := buildQueryMessage(dns.Fqdn("example.com"), dns.TypeA, dns.ClassINET, 1232, false)
	if m2.CheckingDisabled {
		t.Fatal("expected CD clear when false")
	}
}
