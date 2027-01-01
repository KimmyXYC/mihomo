package finalmask

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/randv2"
)

func init() {
	RegisterUDP("mkcp-legacy", buildMkcpLegacyUDP, true)
}

type mkcpLegacyMask struct {
	headerKind string
	domain     string
	encryption string
	password   string
}

func buildMkcpLegacyUDP(raw json.RawMessage) (UDPMask, error) {
	var cfg struct {
		Header     string `json:"header"`
		Encryption string `json:"encryption"`
		Value      string `json:"value"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	enc := strings.ToLower(strings.TrimSpace(cfg.Encryption))
	hdr := strings.ToLower(strings.TrimSpace(cfg.Header))
	if enc != "" {
		switch enc {
		case "original", "aes-128-gcm":
		default:
			return nil, fmt.Errorf("mkcp-legacy: unsupported encryption %q", cfg.Encryption)
		}
		return &mkcpLegacyMask{encryption: enc, password: cfg.Value}, nil
	}
	switch hdr {
	case "dns", "dtls", "srtp", "utp", "wechat", "wechat-video", "wireguard":
		domain := cfg.Value
		if hdr == "dns" && domain == "" {
			domain = "www.baidu.com"
		}
		return &mkcpLegacyMask{headerKind: hdr, domain: domain}, nil
	default:
		return nil, fmt.Errorf("mkcp-legacy: invalid header %q", cfg.Header)
	}
}

func (m *mkcpLegacyMask) OwnsSocket() bool { return false }

func (m *mkcpLegacyMask) WrapPacketConn(_ context.Context, pc net.PacketConn, _ netip.AddrPort, _ C.Dialer, _ DialMeta) (net.PacketConn, error) {
	if m.encryption == "aes-128-gcm" {
		sum := sha256.Sum256([]byte(m.password))
		block, err := aes.NewCipher(sum[:16])
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return &mkcpAESGCMConn{PacketConn: pc, aead: aead}, nil
	}
	if m.encryption == "original" {
		return &mkcpOriginalConn{PacketConn: pc}, nil
	}
	return &mkcpHeaderConn{
		PacketConn: pc,
		kind:       m.headerKind,
		dnsHeader:  buildFakeDNSHeader(m.domain),
		seq:        randv2.Uint32(),
		epoch:      uint16(randv2.Uint32()),
		connID:     uint16(randv2.Uint32()),
	}, nil
}

// --- AES-128-GCM (Xray mkcp/aes128gcm) ---

type mkcpAESGCMConn struct {
	net.PacketConn
	aead cipher.AEAD
}

func (c *mkcpAESGCMConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	nonceSize := c.aead.NonceSize()
	out := make([]byte, nonceSize, nonceSize+len(p)+c.aead.Overhead())
	if _, err := cryptorand.Read(out[:nonceSize]); err != nil {
		return 0, err
	}
	out = c.aead.Seal(out, out[:nonceSize], p, nil)
	n, err := c.PacketConn.WriteTo(out, addr)
	if err != nil {
		return 0, err
	}
	if n < len(out) {
		if n <= nonceSize+c.aead.Overhead() {
			return 0, nil
		}
		return n - nonceSize - c.aead.Overhead(), nil
	}
	return len(p), nil
}

func (c *mkcpAESGCMConn) ReadFrom(p []byte) (int, net.Addr, error) {
	nonceSize := c.aead.NonceSize()
	overhead := c.aead.Overhead()
	buf := make([]byte, len(p)+nonceSize+overhead)
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if n < nonceSize+overhead {
			continue
		}
		plain, err := c.aead.Open(p[:0], buf[:nonceSize], buf[nonceSize:n], nil)
		if err != nil {
			continue
		}
		return len(plain), addr, nil
	}
}

// --- Original FNV-1a XOR authenticator ---

type mkcpOriginalConn struct {
	net.PacketConn
}

func (c *mkcpOriginalConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	rawLen := 6 + len(p)
	paddedLen := rawLen
	if extra := 4 - paddedLen%4; extra != 4 {
		paddedLen += extra
	}
	buf := make([]byte, paddedLen)
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(p)))
	copy(buf[6:], p)

	h := fnv.New32a()
	_, _ = h.Write(buf[4:rawLen])
	binary.BigEndian.PutUint32(buf[:4], h.Sum32())

	for i := 4; i < paddedLen; i++ {
		buf[i] ^= buf[i-4]
	}
	n, err := c.PacketConn.WriteTo(buf[:rawLen], addr)
	if err != nil {
		return 0, err
	}
	if n < rawLen {
		if n <= 6 {
			return 0, nil
		}
		return n - 6, nil
	}
	return len(p), nil
}

func (c *mkcpOriginalConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, len(p)+6+4)
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf[:len(p)+6])
		if err != nil {
			return 0, addr, err
		}
		if n < 6 {
			continue
		}
		paddedLen := n
		if extra := 4 - paddedLen%4; extra != 4 {
			for i := n; i < n+extra; i++ {
				buf[i] = 0
			}
			paddedLen += extra
		}
		for i := paddedLen - 1; i >= 4; i-- {
			buf[i] ^= buf[i-4]
		}
		h := fnv.New32a()
		_, _ = h.Write(buf[4:n])
		if binary.BigEndian.Uint32(buf[:4]) != h.Sum32() {
			continue
		}
		length := int(binary.BigEndian.Uint16(buf[4:6]))
		if n-6 != length {
			continue
		}
		return copy(p, buf[6:n]), addr, nil
	}
}

// --- Fake protocol headers (srtp/utp/wechat/dtls/wireguard/dns) ---

type mkcpHeaderConn struct {
	net.PacketConn
	kind      string
	dnsHeader []byte
	seq       uint32
	epoch     uint16
	connID    uint16
}

func (c *mkcpHeaderConn) headerSize() int {
	switch c.kind {
	case "srtp", "utp", "wireguard":
		return 4
	case "wechat", "wechat-video", "dtls":
		return 13
	case "dns":
		return len(c.dnsHeader)
	default:
		return 0
	}
}

func (c *mkcpHeaderConn) serializeHeader(b []byte) {
	seq := atomic.AddUint32(&c.seq, 1)
	switch c.kind {
	case "srtp":
		binary.BigEndian.PutUint16(b[0:2], 0xb5e8)
		binary.BigEndian.PutUint16(b[2:4], uint16(seq))
	case "utp":
		binary.BigEndian.PutUint16(b[0:2], c.connID)
		b[2] = 1
		b[3] = 0
	case "wireguard":
		b[0] = 0x04
		b[1] = 0x00
		b[2] = 0x00
		b[3] = 0x00
	case "wechat", "wechat-video":
		b[0] = 0xa1
		b[1] = 0x08
		binary.BigEndian.PutUint32(b[2:6], seq)
		b[6], b[7], b[8], b[9], b[10], b[11], b[12] = 0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30
	case "dtls":
		b[0], b[1], b[2] = 23, 254, 253
		binary.BigEndian.PutUint16(b[3:5], c.epoch)
		b[5], b[6] = 0, 0
		binary.BigEndian.PutUint32(b[7:11], seq)
		binary.BigEndian.PutUint16(b[11:13], 17)
	case "dns":
		copy(b, c.dnsHeader)
		binary.BigEndian.PutUint16(b[0:2], uint16(seq))
	}
}

func buildFakeDNSHeader(domain string) []byte {
	if domain == "" {
		return nil
	}
	var out []byte
	out = append(out, 0, 0, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0x00, 0x00, 0x01, 0x00, 0x01)
	return out
}

func (c *mkcpHeaderConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	hs := c.headerSize()
	out := make([]byte, hs+len(p))
	c.serializeHeader(out[:hs])
	copy(out[hs:], p)
	n, err := c.PacketConn.WriteTo(out, addr)
	if err != nil {
		return 0, err
	}
	if n < len(out) {
		if n <= hs {
			return 0, nil
		}
		return n - hs, nil
	}
	return len(p), nil
}

func (c *mkcpHeaderConn) ReadFrom(p []byte) (int, net.Addr, error) {
	hs := c.headerSize()
	buf := make([]byte, len(p)+hs)
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if n < hs {
			continue
		}
		return copy(p, buf[hs:n]), addr, nil
	}
}
