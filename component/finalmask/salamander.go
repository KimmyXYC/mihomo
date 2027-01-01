package finalmask

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"

	C "github.com/metacubex/mihomo/constant"
	"golang.org/x/crypto/blake2b"
)

func init() {
	RegisterUDP("salamander", buildSalamanderUDP, true)
}

const (
	salamanderPSKMinLen = 4
	salamanderSaltLen   = 8
	salamanderKeyLen    = blake2b.Size256
)

type salamanderMask struct {
	psk []byte
}

func buildSalamanderUDP(raw json.RawMessage) (UDPMask, error) {
	var cfg struct {
		Password   string   `json:"password"`
		PacketSize IntRange `json:"packetSize"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if cfg.PacketSize.To > 0 {
		return nil, fmt.Errorf("salamander gecko packetSize mode is not supported")
	}
	if len(cfg.Password) < salamanderPSKMinLen {
		return nil, fmt.Errorf("salamander password must be at least %d bytes", salamanderPSKMinLen)
	}
	return &salamanderMask{psk: []byte(cfg.Password)}, nil
}

func (m *salamanderMask) OwnsSocket() bool { return false }

func (m *salamanderMask) WrapPacketConn(_ context.Context, pc net.PacketConn, _ netip.AddrPort, _ C.Dialer, _ DialMeta) (net.PacketConn, error) {
	return &salamanderPacketConn{
		PacketConn: pc,
		psk:        m.psk,
	}, nil
}

type salamanderPacketConn struct {
	net.PacketConn
	psk []byte
}

func (c *salamanderPacketConn) deriveKey(salt []byte) [salamanderKeyLen]byte {
	in := make([]byte, len(c.psk)+salamanderSaltLen)
	copy(in, c.psk)
	copy(in[len(c.psk):], salt[:salamanderSaltLen])
	return blake2b.Sum256(in)
}

func (c *salamanderPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	out := make([]byte, len(p)+salamanderSaltLen)
	if _, err := rand.Read(out[:salamanderSaltLen]); err != nil {
		return 0, err
	}
	key := c.deriveKey(out[:salamanderSaltLen])
	for i, b := range p {
		out[i+salamanderSaltLen] = b ^ key[i%salamanderKeyLen]
	}
	n, err := c.PacketConn.WriteTo(out, addr)
	if err != nil {
		return 0, err
	}
	if n < len(out) {
		if n <= salamanderSaltLen {
			return 0, nil
		}
		return n - salamanderSaltLen, nil
	}
	return len(p), nil
}

func (c *salamanderPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, len(p)+salamanderSaltLen)
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if n <= salamanderSaltLen {
			continue
		}
		key := c.deriveKey(buf[:salamanderSaltLen])
		plainLen := n - salamanderSaltLen
		for i := 0; i < plainLen; i++ {
			p[i] = buf[i+salamanderSaltLen] ^ key[i%salamanderKeyLen]
		}
		return plainLen, addr, nil
	}
}
