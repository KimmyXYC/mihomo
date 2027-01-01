package finalmask

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"

	C "github.com/metacubex/mihomo/constant"
)

func init() {
	RegisterTCP("proxy-protocol", buildProxyProtocolTCP, true)
}

var proxyProtoV2Sig = [12]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

type proxyProtocolMask struct {
	version uint8
}

func buildProxyProtocolTCP(raw json.RawMessage) (TCPMask, error) {
	var cfg struct {
		Version uint8 `json:"version"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if cfg.Version == 0 {
		cfg.Version = 2
	}
	if cfg.Version != 1 && cfg.Version != 2 {
		return nil, fmt.Errorf("PROXY protocol version must be 1 or 2")
	}
	return &proxyProtocolMask{version: cfg.Version}, nil
}

func (m *proxyProtocolMask) WrapConn(_ context.Context, conn net.Conn, _ string, _ C.Dialer, meta DialMeta) (net.Conn, error) {
	src := meta.Source
	if !src.IsValid() {
		src = addrToAddrPort(conn.LocalAddr())
	}
	dst := addrToAddrPort(conn.RemoteAddr())

	var header []byte
	if m.version == 1 {
		header = encodeProxyV1(src, dst)
	} else {
		header = encodeProxyV2(src, dst)
	}
	if _, err := conn.Write(header); err != nil {
		return nil, fmt.Errorf("proxy-protocol write: %w", err)
	}
	return conn, nil
}

func addrToAddrPort(a net.Addr) netip.AddrPort {
	if a == nil {
		return netip.AddrPort{}
	}
	switch v := a.(type) {
	case *net.TCPAddr:
		return v.AddrPort()
	case *net.UDPAddr:
		return v.AddrPort()
	default:
		ap, _ := netip.ParseAddrPort(a.String())
		return ap
	}
}

func encodeProxyV1(src, dst netip.AddrPort) []byte {
	if !src.IsValid() || !dst.IsValid() {
		return []byte("PROXY UNKNOWN\r\n")
	}
	srcIP := src.Addr().Unmap()
	dstIP := dst.Addr().Unmap()
	if srcIP.Is4() && dstIP.Is4() {
		return []byte(fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n", srcIP, dstIP, src.Port(), dst.Port()))
	}
	if srcIP.Is6() && dstIP.Is6() {
		return []byte(fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", srcIP, dstIP, src.Port(), dst.Port()))
	}
	// Mixed families: map IPv4 to IPv4-mapped IPv6 for TCP6.
	return []byte(fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", netip.AddrFrom16(srcIP.As16()), netip.AddrFrom16(dstIP.As16()), src.Port(), dst.Port()))
}

func encodeProxyV2(src, dst netip.AddrPort) []byte {
	if !src.IsValid() || !dst.IsValid() {
		out := make([]byte, 16)
		copy(out[:12], proxyProtoV2Sig[:])
		out[12] = 0x20 // version 2, LOCAL command
		out[13] = 0x00 // AF_UNSPEC
		return out
	}
	srcIP := src.Addr().Unmap()
	dstIP := dst.Addr().Unmap()
	if srcIP.Is4() && dstIP.Is4() {
		out := make([]byte, 16+12)
		copy(out[:12], proxyProtoV2Sig[:])
		out[12] = 0x21 // version 2, PROXY command
		out[13] = 0x11 // AF_INET + STREAM
		binary.BigEndian.PutUint16(out[14:16], 12)
		s4 := srcIP.As4()
		d4 := dstIP.As4()
		copy(out[16:20], s4[:])
		copy(out[20:24], d4[:])
		binary.BigEndian.PutUint16(out[24:26], src.Port())
		binary.BigEndian.PutUint16(out[26:28], dst.Port())
		return out
	}
	out := make([]byte, 16+36)
	copy(out[:12], proxyProtoV2Sig[:])
	out[12] = 0x21 // version 2, PROXY command
	out[13] = 0x21 // AF_INET6 + STREAM
	binary.BigEndian.PutUint16(out[14:16], 36)
	s16 := srcIP.As16()
	d16 := dstIP.As16()
	copy(out[16:32], s16[:])
	copy(out[32:48], d16[:])
	binary.BigEndian.PutUint16(out[48:50], src.Port())
	binary.BigEndian.PutUint16(out[50:52], dst.Port())
	return out
}
