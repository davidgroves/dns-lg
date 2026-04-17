package dnsengine

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func exchangeDoQ(ctx context.Context, in QueryInput, addr string, msg *dns.Msg, start time.Time, wrapType, wrapClass bool) (*QueryResult, error) {
	sni := strings.TrimSpace(in.TLSServerName)
	if sni == "" {
		sni = tlsServerName(addr, in.Server)
	}
	tlsConf := &tls.Config{
		NextProtos: []string{"doq"},
		MinVersion: tls.VersionTLS12,
		ServerName: sni,
	}
	quicConf := &quic.Config{
		MaxIdleTimeout: in.Timeout,
	}

	conn, err := quic.DialAddr(ctx, addr, tlsConf, quicConf)
	if err != nil {
		return nil, fmt.Errorf("doq: dial: %w", err)
	}
	defer conn.CloseWithError(0, "")

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("doq: open stream: %w", err)
	}
	defer stream.Close()

	if d, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(d)
	}

	payload, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("doq: pack: %w", err)
	}
	if err := writeDNSFramed(stream, payload); err != nil {
		return nil, fmt.Errorf("doq: write: %w", err)
	}

	replyWire, err := readDNSFramed(stream)
	if err != nil {
		return nil, fmt.Errorf("doq: read: %w", err)
	}

	r := new(dns.Msg)
	if err := r.Unpack(replyWire); err != nil {
		return nil, fmt.Errorf("doq: unpack: %w", err)
	}

	res := &QueryResult{}
	fillResult(res, r, start, "doq", false, wrapType, wrapClass)
	return res, nil
}
