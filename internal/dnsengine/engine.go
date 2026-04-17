package dnsengine

import (
	"context"
	"crypto/tls"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type Protocol string

const (
	ProtocolUDP  Protocol = "udp"
	ProtocolTCP  Protocol = "tcp"
	ProtocolAuto Protocol = "auto"
	ProtocolDoH  Protocol = "doh"
	ProtocolDoT  Protocol = "dot"
	ProtocolDoQ  Protocol = "doq"
)

type QueryInput struct {
	Name          string
	Type          string
	Class         string
	Protocol      Protocol
	Timeout       time.Duration
	UDPSize       uint16
	CD            bool // set CD on outgoing query
	Server        string
	Port          int
	TLSServerName string // SNI for DoT/DoQ when Server is an IP (optional)
}

type QueryResult struct {
	Question          []QuestionRR `json:"question"`
	Answer            []AnswerRR   `json:"answer"`
	Authority         []AnswerRR   `json:"authority"`
	Additional        []AnswerRR   `json:"additional"`
	ResponseCode      string       `json:"response_code"`
	ResponseCodeValue int          `json:"response_code_value"`
	Flags             MsgFlags     `json:"flags"`
	EDNS              *EDNSReport  `json:"edns,omitempty"`
	DigText           string       `json:"dig_text,omitempty"`
	DurationMs        float64      `json:"duration_ms"`
	Bytes             int          `json:"bytes"`
	ProtocolUsed      string       `json:"protocol_used"`
	TCPFallback       bool         `json:"tcp_fallback"`
	Error             string       `json:"error,omitempty"`
}

type MsgFlags struct {
	QR bool `json:"qr"`
	AA bool `json:"aa"`
	TC bool `json:"tc"`
	RD bool `json:"rd"`
	RA bool `json:"ra"`
	AD bool `json:"ad"`
	CD bool `json:"cd"`
}

// EDNSReport summarizes the OPT pseudo-RR (RFC 6891).
type EDNSReport struct {
	UDPPayloadSize    uint16           `json:"udp_payload_size"`
	Version           uint8            `json:"version"`
	DO                bool             `json:"do"`
	Z                 uint16           `json:"z"`                   // must be 0 per RFC; non-zero is reserved / notable
	ExtendedRcodeBits uint8            `json:"extended_rcode_bits"` // high 8 bits of OPT TTL (extended RCODE nibble shift applied in msg.Rcode by miekg)
	OptionFlags       EDNSOptionFlags  `json:"option_flags"`
	Options           []EDNSOptionInfo `json:"options"`
}

// EDNSOptionFlags are boolean aspects commonly carried inside EDNS options (not wire flags on the OPT header).
type EDNSOptionFlags struct {
	HasNSID      bool `json:"has_nsid"`
	HasCookie    bool `json:"has_cookie"`
	HasSubnet    bool `json:"has_client_subnet"`
	HasEDE       bool `json:"has_ede"`
	HasPadding   bool `json:"has_padding"`
	HasExpire    bool `json:"has_expire"`
	HasKeepalive bool `json:"has_tcp_keepalive"`
}

type EDNSOptionInfo struct {
	Code     uint16 `json:"code"`
	CodeName string `json:"code_name,omitempty"`
	Summary  string `json:"summary,omitempty"`
	RawHex   string `json:"raw_hex"`
}

type QuestionRR struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Class string `json:"class"`
}

type AnswerRR struct {
	Name  string `json:"name"`
	TTL   uint32 `json:"ttl"`
	Type  string `json:"type"`
	Class string `json:"class"`
	RData string `json:"rdata"`
}

func Execute(ctx context.Context, in QueryInput) (*QueryResult, error) {
	if in.Timeout <= 0 {
		in.Timeout = 5 * time.Second
	}
	qname := dns.Fqdn(in.Name)
	qtype, wrapType, err := parseQType(in.Type)
	if err != nil {
		return nil, err
	}
	qclass, wrapClass, err := parseQClass(in.Class)
	if err != nil {
		return nil, err
	}
	msg := buildQueryMessage(qname, qtype, qclass, in.UDPSize, in.CD)
	start := time.Now()
	res := &QueryResult{}

	c := new(dns.Client)
	c.Timeout = in.Timeout

	switch in.Protocol {
	case ProtocolDoH:
		return exchangeDoH(ctx, in, msg, start, wrapType, wrapClass)
	case ProtocolDoQ:
		addr := resolverAddr(in.Server, in.Port)
		return exchangeDoQ(ctx, in, addr, msg, start, wrapType, wrapClass)
	case ProtocolDoT:
		addr := resolverAddr(in.Server, in.Port)
		c.Net = "tcp-tls"
		sni := strings.TrimSpace(in.TLSServerName)
		if sni == "" {
			sni = tlsServerName(addr, in.Server)
		}
		c.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: sni,
		}
		r, _, err := c.ExchangeContext(ctx, msg, addr)
		if err != nil {
			return nil, err
		}
		fillResult(res, r, start, "dot", false, wrapType, wrapClass)
		return res, nil
	case ProtocolTCP:
		addr := resolverAddr(in.Server, in.Port)
		c.Net = "tcp"
		r, _, err := c.ExchangeContext(ctx, msg, addr)
		if err != nil {
			return nil, err
		}
		fillResult(res, r, start, "tcp", false, wrapType, wrapClass)
		return res, nil
	case ProtocolUDP, ProtocolAuto, "":
		addr := resolverAddr(in.Server, in.Port)
		c.Net = "udp"
		r, _, err := c.ExchangeContext(ctx, msg, addr)
		if err != nil {
			return nil, err
		}
		used := "udp"
		fallback := false
		if (in.Protocol == ProtocolAuto || in.Protocol == "") && r != nil && r.Truncated {
			c.Net = "tcp"
			r2, _, err2 := c.ExchangeContext(ctx, msg, addr)
			if err2 != nil {
				fillResult(res, r, start, used, false, wrapType, wrapClass)
				return res, err2
			}
			r = r2
			used = "tcp"
			fallback = true
		}
		fillResult(res, r, start, used, fallback, wrapType, wrapClass)
		return res, nil
	default:
		return nil, fmt.Errorf("invalid protocol %q", in.Protocol)
	}
}

func parseQType(s string) (uint16, bool, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return dns.TypeA, false, nil
	}
	if u := strings.ToUpper(s); strings.HasPrefix(u, "TYPE") {
		n64, err := strconv.ParseUint(strings.TrimPrefix(u, "TYPE"), 10, 16)
		if err != nil {
			return 0, false, fmt.Errorf("qtype: %w", err)
		}
		return uint16(n64), true, nil
	}
	t, ok := dns.StringToType[strings.ToUpper(s)]
	if !ok {
		return 0, false, fmt.Errorf("unknown qtype %q", s)
	}
	return t, false, nil
}

func parseQClass(s string) (uint16, bool, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return dns.ClassINET, false, nil
	}
	if u := strings.ToUpper(s); strings.HasPrefix(u, "CLASS") {
		n64, err := strconv.ParseUint(strings.TrimPrefix(u, "CLASS"), 10, 16)
		if err != nil {
			return 0, false, fmt.Errorf("qclass: %w", err)
		}
		return uint16(n64), true, nil
	}
	c, ok := dns.StringToClass[strings.ToUpper(s)]
	if !ok {
		return 0, false, fmt.Errorf("unknown qclass %q", s)
	}
	return c, false, nil
}

func fillResult(res *QueryResult, r *dns.Msg, start time.Time, proto string, tcpFallback, wrapType, wrapClass bool) {
	res.DurationMs = float64(time.Since(start).Milliseconds())
	res.ProtocolUsed = proto
	res.TCPFallback = tcpFallback
	if r == nil {
		return
	}
	rc := r.Rcode
	res.ResponseCodeValue = rc
	if s, ok := dns.RcodeToString[rc]; ok {
		res.ResponseCode = s
	} else {
		res.ResponseCode = fmt.Sprintf("RCODE%d", rc)
	}
	res.Flags = MsgFlags{
		QR: r.Response,
		AA: r.Authoritative, TC: r.Truncated, RD: r.RecursionDesired, RA: r.RecursionAvailable, AD: r.AuthenticatedData, CD: r.CheckingDisabled,
	}
	res.EDNS = extractEDNS(r)
	for _, q := range r.Question {
		res.Question = append(res.Question, QuestionRR{
			Name:  q.Name,
			Type:  typeString(q.Qtype, wrapType),
			Class: classString(q.Qclass, wrapClass),
		})
	}
	for _, rr := range r.Answer {
		res.Answer = append(res.Answer, serializeRR(rr, wrapType, wrapClass))
	}
	for _, rr := range r.Ns {
		res.Authority = append(res.Authority, serializeRR(rr, wrapType, wrapClass))
	}
	for _, rr := range r.Extra {
		if rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		res.Additional = append(res.Additional, serializeRR(rr, wrapType, wrapClass))
	}
	pack, _ := r.Pack()
	res.Bytes = len(pack)
	res.DigText = r.String()
}

func typeString(t uint16, forceNum bool) string {
	if forceNum {
		return fmt.Sprintf("TYPE%d", t)
	}
	s := dns.TypeToString[t]
	if s == "" {
		return fmt.Sprintf("TYPE%d", t)
	}
	return s
}

func classString(c uint16, forceNum bool) string {
	if forceNum {
		return fmt.Sprintf("CLASS%d", c)
	}
	s := dns.ClassToString[c]
	if s == "" {
		return fmt.Sprintf("CLASS%d", c)
	}
	return s
}

func serializeRR(rr dns.RR, wrapType, wrapClass bool) AnswerRR {
	h := rr.Header()
	out := AnswerRR{
		Name:  h.Name,
		TTL:   h.Ttl,
		Type:  typeString(h.Rrtype, wrapType),
		Class: classString(h.Class, wrapClass),
	}
	line := rr.String()
	parts := strings.Split(line, "\t")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if len(parts) >= 5 {
		out.RData = strings.TrimSpace(strings.Join(parts[4:], "\t"))
		return out
	}
	f := strings.Fields(line)
	if len(f) >= 5 {
		out.RData = strings.Join(f[4:], " ")
		return out
	}
	out.RData = line
	return out
}
