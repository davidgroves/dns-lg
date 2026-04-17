package dnsengine

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// ValidProtocol reports whether p is a supported query transport (including empty for caller defaulting).
func ValidProtocol(p Protocol) bool {
	switch p {
	case ProtocolUDP, ProtocolTCP, ProtocolAuto, ProtocolDoH, ProtocolDoT, ProtocolDoQ:
		return true
	default:
		return false
	}
}

func buildQueryMessage(qname string, qtype, qclass uint16, udpSize uint16, cd bool) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(qname, qtype)
	msg.Question[0].Qclass = qclass
	msg.CheckingDisabled = cd
	if udpSize > 0 {
		msg.SetEdns0(udpSize, false)
	} else {
		msg.SetEdns0(dns.DefaultMsgSize, false)
	}
	return msg
}

func resolverAddr(server string, port int) string {
	server = strings.TrimSpace(server)
	if server == "" {
		return net.JoinHostPort("", strconv.Itoa(port))
	}
	// DoH uses full URL as Server; never dial host:port this way.
	if strings.HasPrefix(strings.ToLower(server), "https://") {
		return server
	}
	return net.JoinHostPort(server, strconv.Itoa(port))
}

// tlsServerName returns the host portion of host:port for SNI, or server if parsing fails.
func tlsServerName(hostPort, serverFallback string) string {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return serverFallback
	}
	return host
}

func writeDNSFramed(w io.Writer, b []byte) error {
	if len(b) > 0xffff {
		return fmt.Errorf("dns message too large (%d)", len(b))
	}
	var ln [2]byte
	binary.BigEndian.PutUint16(ln[:], uint16(len(b)))
	if _, err := w.Write(ln[:]); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

func readDNSFramed(r io.Reader) ([]byte, error) {
	var ln [2]byte
	if _, err := io.ReadFull(r, ln[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(ln[:]))
	if n > dns.MaxMsgSize {
		return nil, fmt.Errorf("invalid dns frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
