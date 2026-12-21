package outbound

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/component/fragment"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

type MaskOptions struct {
	FinalMask any `proxy:"finalmask,omitempty"`
	Fragment  struct {
		Enabled bool `proxy:"enabled,omitempty"`
		fragment.Options
	} `proxy:"fragment,omitempty"`
	TLSFragment       bool   `proxy:"tls-fragment,omitempty"`
	TLSRecordFragment bool   `proxy:"tls-record-fragment,omitempty"`
	Delay             string `proxy:"tls-fragment-fallback-delay,omitempty"`
}

type finalMaskLayer interface{ wrap(net.Conn) net.Conn }
type fragmentLayer struct{ cfg *fragment.Config }

func (l fragmentLayer) wrap(c net.Conn) net.Conn { return fragment.NewConn(c, l.cfg) }

type maskChain struct {
	layers []finalMaskLayer
	engine maskEngine
	quic   *maskQUIC
}

type maskSourceKey struct{}

// Preserve the original source for PROXY protocol before transport dialing.
type maskSourceAdapter struct{ ProxyAdapter }

func (p maskSourceAdapter) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	return p.ProxyAdapter.DialContext(context.WithValue(ctx, maskSourceKey{}, m.SourceAddrPort()), m)
}
func (p maskSourceAdapter) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	return p.ProxyAdapter.ListenPacketContext(context.WithValue(ctx, maskSourceKey{}, m.SourceAddrPort()), m)
}
func (b *BasicOption) WithMaskSource(p ProxyAdapter) ProxyAdapter {
	if b.masks.engine != nil {
		return maskSourceAdapter{p}
	}
	return p
}

type maskEngine interface {
	wrapTCP(context.Context, C.Dialer, net.Conn, string) (net.Conn, error)
	hasUDP() bool
	listenUDP(context.Context, C.Dialer, string, string, netip.AddrPort) (net.PacketConn, error)
}

func (b *BasicOption) ConfigureMasks(o MaskOptions) error {
	var m maskChain
	if o.FinalMask != nil {
		if err := m.configure(o.FinalMask); err != nil {
			return fmt.Errorf("finalmask: %w", err)
		}
	}
	if o.Fragment.Enabled {
		cfg, err := fragment.ParseConfig(o.Fragment.Options)
		if err != nil {
			return err
		}
		m.layers = append(m.layers, fragmentLayer{cfg})
	}
	if o.TLSFragment && o.TLSRecordFragment {
		return fmt.Errorf("tls-fragment and tls-record-fragment are mutually exclusive")
	}
	delay := 500 * time.Millisecond
	if o.Delay != "" {
		d, err := time.ParseDuration(o.Delay)
		if err != nil || d < 0 || d > 10*time.Second {
			return fmt.Errorf("invalid tls-fragment-fallback-delay %q", o.Delay)
		}
		delay = d
	}
	if o.TLSFragment || o.TLSRecordFragment {
		m.layers = append(m.layers, fragmentLayer{fragment.NewSNIConfig(o.TLSRecordFragment, delay)})
	}
	b.masks = m
	return nil
}

func (m maskChain) dialer(d C.Dialer) C.Dialer {
	if m.engine == nil && len(m.layers) == 0 && (m.quic == nil || !m.quic.noGSO) {
		return d
	}
	return &finalMaskDialer{d, m}
}

type finalMaskDialer struct {
	C.Dialer
	masks maskChain
}

func (d *finalMaskDialer) ListenPacket(ctx context.Context, network, address string, remote netip.AddrPort) (net.PacketConn, error) {
	if e := d.masks.engine; e != nil && e.hasUDP() && (network == "udp" || network == "udp4" || network == "udp6") {
		return e.listenUDP(ctx, d.Dialer, network, address, remote)
	}
	pc, err := d.Dialer.ListenPacket(ctx, network, address, remote)
	if err == nil && d.masks.quic != nil && d.masks.quic.noGSO {
		// Hide UDP message offload methods from quic-go on this socket only.
		return struct{ net.PacketConn }{pc}, nil
	}
	return pc, err
}

type packetStream struct {
	net.PacketConn
	remote net.Addr
}

func (c *packetStream) RemoteAddr() net.Addr        { return c.remote }
func (c *packetStream) Read(b []byte) (int, error)  { n, _, err := c.ReadFrom(b); return n, err }
func (c *packetStream) Write(b []byte) (int, error) { return c.WriteTo(b, c.remote) }

func resolveMaskRemote(ctx context.Context, address string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if ap, err := netip.ParseAddrPort(address); err == nil {
		return ap, nil
	}
	ip, err := resolver.ResolveIP(ctx, host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.ParseAddrPort(net.JoinHostPort(ip.String(), port))
}

func (d *finalMaskDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	e := d.masks.engine
	if e != nil && e.hasUDP() && (network == "udp" || network == "udp4" || network == "udp6") {
		remote, err := resolveMaskRemote(ctx, address)
		if err != nil {
			return nil, err
		}
		pc, err := d.ListenPacket(ctx, network, "", remote)
		if err != nil {
			return nil, err
		}
		return &packetStream{pc, net.UDPAddrFromAddrPort(remote)}, nil
	}
	c, err := d.Dialer.DialContext(ctx, network, address)
	if err != nil || (network != "tcp" && network != "tcp4" && network != "tcp6") {
		return c, err
	}
	if e != nil {
		c, err = e.wrapTCP(ctx, d.Dialer, c, address)
		if err != nil {
			return nil, err
		}
	}
	for _, l := range d.masks.layers {
		c = l.wrap(c)
	}
	return c, nil
}
