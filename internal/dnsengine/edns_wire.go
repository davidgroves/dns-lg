package dnsengine

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

func extractEDNS(m *dns.Msg) *EDNSReport {
	for _, rr := range m.Extra {
		opt, ok := rr.(*dns.OPT)
		if !ok {
			continue
		}
		rep := &EDNSReport{
			UDPPayloadSize:    opt.UDPSize(),
			Version:           opt.Version(),
			DO:                opt.Do(),
			Z:                 opt.Z(),
			ExtendedRcodeBits: uint8(opt.Hdr.Ttl >> 24),
		}
		for _, o := range opt.Option {
			switch o.Option() {
			case dns.EDNS0NSID:
				rep.OptionFlags.HasNSID = true
			case dns.EDNS0COOKIE:
				rep.OptionFlags.HasCookie = true
			case dns.EDNS0SUBNET:
				rep.OptionFlags.HasSubnet = true
			case dns.EDNS0EDE:
				rep.OptionFlags.HasEDE = true
			case dns.EDNS0PADDING:
				rep.OptionFlags.HasPadding = true
			case dns.EDNS0EXPIRE:
				rep.OptionFlags.HasExpire = true
			case dns.EDNS0TCPKEEPALIVE:
				rep.OptionFlags.HasKeepalive = true
			}
			code := o.Option()
			name := ednsOptionCodeName(code)
			if name == "" {
				name = fmt.Sprintf("OPTION_%d", code)
			}
			rawHex := ednsOptionRawHex(o)
			rep.Options = append(rep.Options, EDNSOptionInfo{
				Code:     code,
				CodeName: name,
				Summary:  strings.TrimSpace(o.String()),
				RawHex:   rawHex,
			})
		}
		return rep
	}
	return nil
}

func ednsOptionCodeName(code uint16) string {
	switch code {
	case dns.EDNS0LLQ:
		return "LLQ"
	case dns.EDNS0UL:
		return "UL"
	case dns.EDNS0NSID:
		return "NSID"
	case dns.EDNS0ESU:
		return "ESU"
	case dns.EDNS0DAU:
		return "DAU"
	case dns.EDNS0DHU:
		return "DHU"
	case dns.EDNS0N3U:
		return "N3U"
	case dns.EDNS0SUBNET:
		return "CLIENT_SUBNET"
	case dns.EDNS0EXPIRE:
		return "EXPIRE"
	case dns.EDNS0COOKIE:
		return "COOKIE"
	case dns.EDNS0TCPKEEPALIVE:
		return "TCP_KEEPALIVE"
	case dns.EDNS0PADDING:
		return "PADDING"
	case dns.EDNS0EDE:
		return "EDE"
	default:
		if code >= dns.EDNS0LOCALSTART && code <= dns.EDNS0LOCALEND {
			return "LOCAL_EXPERIMENTAL"
		}
		return ""
	}
}

// ednsOptionRawHex returns the option payload as hex using only exported fields
// (miekg's EDNS0.pack is not callable from another package).
func ednsOptionRawHex(o dns.EDNS0) string {
	var b []byte
	var err error
	switch e := o.(type) {
	case *dns.EDNS0_NSID:
		b, err = hex.DecodeString(e.Nsid)
	case *dns.EDNS0_COOKIE:
		b, err = hex.DecodeString(e.Cookie)
	case *dns.EDNS0_LOCAL:
		b = append([]byte(nil), e.Data...)
	case *dns.EDNS0_PADDING:
		b = append([]byte(nil), e.Padding...)
	case *dns.EDNS0_DAU:
		b = append([]byte(nil), e.AlgCode...)
	case *dns.EDNS0_DHU:
		b = append([]byte(nil), e.AlgCode...)
	case *dns.EDNS0_N3U:
		b = append([]byte(nil), e.AlgCode...)
	case *dns.EDNS0_EXPIRE:
		b, err = packEDNSExpire(e)
	case *dns.EDNS0_UL:
		b, err = packEDNSUL(e)
	case *dns.EDNS0_LLQ:
		b, err = packEDNSLLQ(e)
	case *dns.EDNS0_TCP_KEEPALIVE:
		b, err = packEDNSTCPKeepalive(e)
	case *dns.EDNS0_EDE:
		b = make([]byte, 2+len(e.ExtraText))
		binary.BigEndian.PutUint16(b, e.InfoCode)
		copy(b[2:], e.ExtraText)
	case *dns.EDNS0_ESU:
		b = []byte(e.Uri)
	case *dns.EDNS0_SUBNET:
		b, err = packEDNSSubnet(e)
	default:
		return ""
	}
	if err != nil {
		return ""
	}
	if len(b) == 0 {
		return ""
	}
	return hex.EncodeToString(b)
}

func packEDNSExpire(e *dns.EDNS0_EXPIRE) ([]byte, error) {
	if e.Empty {
		return []byte{}, nil
	}
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, e.Expire)
	return b, nil
}

func packEDNSUL(e *dns.EDNS0_UL) ([]byte, error) {
	var b []byte
	if e.KeyLease == 0 {
		b = make([]byte, 4)
	} else {
		b = make([]byte, 8)
		binary.BigEndian.PutUint32(b[4:], e.KeyLease)
	}
	binary.BigEndian.PutUint32(b, e.Lease)
	return b, nil
}

func packEDNSLLQ(e *dns.EDNS0_LLQ) ([]byte, error) {
	b := make([]byte, 18)
	binary.BigEndian.PutUint16(b[0:], e.Version)
	binary.BigEndian.PutUint16(b[2:], e.Opcode)
	binary.BigEndian.PutUint16(b[4:], e.Error)
	binary.BigEndian.PutUint64(b[6:], e.Id)
	binary.BigEndian.PutUint32(b[14:], e.LeaseLife)
	return b, nil
}

func packEDNSTCPKeepalive(e *dns.EDNS0_TCP_KEEPALIVE) ([]byte, error) {
	if e.Timeout == 0 {
		return []byte{}, nil
	}
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, e.Timeout)
	return b, nil
}

func packEDNSSubnet(e *dns.EDNS0_SUBNET) ([]byte, error) {
	b := make([]byte, 4)
	binary.BigEndian.PutUint16(b[0:], e.Family)
	b[2] = e.SourceNetmask
	b[3] = e.SourceScope
	switch e.Family {
	case 0:
		if e.SourceNetmask != 0 {
			return nil, errors.New("bad address family")
		}
	case 1:
		if e.SourceNetmask > net.IPv4len*8 {
			return nil, errors.New("bad netmask")
		}
		if len(e.Address.To4()) != net.IPv4len {
			return nil, errors.New("bad address")
		}
		ip := e.Address.To4().Mask(net.CIDRMask(int(e.SourceNetmask), net.IPv4len*8))
		needLength := (int(e.SourceNetmask) + 8 - 1) / 8
		b = append(b, ip[:needLength]...)
	case 2:
		if e.SourceNetmask > net.IPv6len*8 {
			return nil, errors.New("bad netmask")
		}
		if len(e.Address) != net.IPv6len {
			return nil, errors.New("bad address")
		}
		ip := e.Address.Mask(net.CIDRMask(int(e.SourceNetmask), net.IPv6len*8))
		needLength := (int(e.SourceNetmask) + 8 - 1) / 8
		b = append(b, ip[:needLength]...)
	default:
		return nil, errors.New("bad address family")
	}
	return b, nil
}
