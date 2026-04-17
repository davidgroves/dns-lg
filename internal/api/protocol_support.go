package api

import (
	"strings"

	"dns-lg/internal/config"
	"dns-lg/internal/dnsengine"
)

func resolverAcceptsRequestProtocol(r *config.ResolverConfig, p dnsengine.Protocol) bool {
	eff := r.EffectiveProtocols()
	set := make(map[string]struct{}, len(eff))
	for _, x := range eff {
		set[strings.ToLower(strings.TrimSpace(x))] = struct{}{}
	}
	has := func(s string) bool {
		_, ok := set[s]
		return ok
	}
	switch p {
	case dnsengine.ProtocolDoH, dnsengine.ProtocolDoT, dnsengine.ProtocolDoQ, dnsengine.ProtocolUDP, dnsengine.ProtocolTCP:
		return has(string(p))
	case dnsengine.ProtocolAuto, "":
		return has("auto") || (has("udp") && has("tcp"))
	default:
		return false
	}
}

func supportedProtocolsSummary(r *config.ResolverConfig) string {
	return strings.Join(r.EffectiveProtocols(), ", ")
}
