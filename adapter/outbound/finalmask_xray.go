//go:build go1.27 && !legacy

package outbound

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"

	C "github.com/metacubex/mihomo/constant"

	xn "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/fragment"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

type xrayMasks struct {
	tcp []internet.TCPMask
	udp []internet.UDPMask
}

// Keep the original mihomo spellings as aliases for Xray's JSON names.
// Do not rewrite opaque strings (packets, keys, scripts, etc.).
func maskJSON(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			key := k
			switch k {
			case "max-split", "max_split":
				key = "maxSplit"
			case "rand-range", "rand_range":
				key = "randRange"
			case "quic-params", "quic_params":
				key = "quicParams"
			}
			if _, ok := v[key]; !ok || key == k {
				out[key] = maskJSON(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = maskJSON(x)
		}
		return out
	}
	return v
}

func (m *maskChain) configure(raw any) error {
	data, err := json.Marshal(maskJSON(raw))
	if err != nil {
		return err
	}
	var cfg conf.FinalMask
	if err = json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	if cfg.Tcp == nil && cfg.Udp == nil && cfg.QuicParams == nil && string(data) != "{}" {
		return fmt.Errorf("expected tcp, udp or quicParams")
	}
	e := new(xrayMasks)
	for i, layer := range cfg.Tcp {
		msg, err := layer.Build(true)
		if err != nil {
			return fmt.Errorf("tcp[%d] %s: %w", i, layer.Type, err)
		}
		mask, ok := msg.(internet.TCPMask)
		if !ok {
			return fmt.Errorf("tcp[%d]: unsupported mask %q", i, layer.Type)
		}
		if f, ok := msg.(*fragment.Config); ok {
			for _, size := range f.LengthsMin {
				if size < 0 {
					return fmt.Errorf("tcp[%d]: negative fragment length", i)
				}
			}
		}
		e.tcp = append(e.tcp, mask)
	}
	for i, layer := range cfg.Udp {
		msg, err := layer.Build(false)
		if err != nil {
			return fmt.Errorf("udp[%d] %s: %w", i, layer.Type, err)
		}
		mask, ok := msg.(internet.UDPMask)
		if !ok {
			return fmt.Errorf("udp[%d]: unsupported mask %q", i, layer.Type)
		}
		if ownsUDP(mask) && i != len(cfg.Udp)-1 {
			return fmt.Errorf("udp[%d]: %s must be the last layer", i, layer.Type)
		}
		e.udp = append(e.udp, mask)
	}
	if len(e.tcp)+len(e.udp) > 0 {
		m.engine = e
	}
	if q := cfg.QuicParams; q != nil {
		// Xray's debug option changes process-wide environment variables.
		debug := q.Debug
		q.Debug = false
		msg, err := q.Build()
		if err != nil {
			return fmt.Errorf("quicParams: %w", err)
		}
		p := msg.(*internet.QuicParams)
		m.quic = &maskQUIC{
			stream: p.InitStreamReceiveWindow, maxStream: p.MaxStreamReceiveWindow,
			conn: p.InitConnReceiveWindow, maxConn: p.MaxConnReceiveWindow,
			idle: p.MaxIdleTimeout, keepAlive: p.KeepAlivePeriod, streams: p.MaxIncomingStreams,
			noPMTU: p.DisablePathMtuDiscovery, noGSO: p.DisableGSO,
			debug: debug, noLossComp: p.BrutalDisableLossCompensation,
			cc: p.Congestion, profile: p.BbrProfile, up: p.BrutalUp, down: p.BrutalDown,
		}
	}
	return nil
}

func maskDialer(inner C.Dialer) *internet.MaskDialer {
	return &internet.MaskDialer{
		OwnerCtx: context.Background(),
		DialTCP: func(ctx context.Context, d xn.Destination) (net.Conn, error) {
			return inner.DialContext(ctx, "tcp", d.NetAddr())
		},
		DialUDP: func(ctx context.Context, d xn.Destination) (net.PacketConn, net.Addr, error) {
			ap, err := resolveMaskRemote(ctx, d.NetAddr())
			if err != nil {
				return nil, nil, err
			}
			pc, err := inner.ListenPacket(ctx, "udp", "", ap)
			return pc, net.UDPAddrFromAddrPort(ap), err
		},
	}
}

func (e *xrayMasks) wrapTCP(ctx context.Context, d C.Dialer, c net.Conn, address string) (net.Conn, error) {
	if len(e.tcp) == 0 {
		return c, nil
	}
	dest, err := xn.ParseDestination("tcp:" + address)
	if err != nil {
		c.Close()
		return nil, err
	}
	dialer := maskDialer(d)
	if src, ok := ctx.Value(maskSourceKey{}).(netip.AddrPort); ok && src.IsValid() {
		dialer.Source = net.TCPAddrFromAddrPort(src)
	}
	// Xray orders masks from application to socket.
	for i := len(e.tcp) - 1; i >= 0; i-- {
		next, err := e.tcp[i].WrapConnClient(ctx, c, &dest, dialer)
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("finalmask.tcp[%d]: %w", i, err)
		}
		c = next
	}
	return &maskStream{Conn: c}, nil
}

// Some upstream masks keep per-write counters. Serialize whole writes so
// concurrent callers cannot interleave fragments or corrupt layer state.
type maskStream struct {
	net.Conn
	mu sync.Mutex
}

func (c *maskStream) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Conn.Write(b)
}

func (e *xrayMasks) hasUDP() bool { return len(e.udp) > 0 }

func ownsUDP(m internet.UDPMask) bool {
	_, owns := m.(interface{ HandleDial() })
	_, dns := m.(*xdns.Config)
	return owns || dns
}

// Xray exposes wrapping of an existing packet socket only on its listener
// path. Adapt the callback to client mode, retaining Xray's header manager,
// ordering, and cleanup without replacing mihomo's socket dialer.
type clientUDP struct {
	internet.UDPMask
	dest   *xn.Destination
	dialer *internet.MaskDialer
}

func (c clientUDP) WrapPacketConnServer(ctx context.Context, pc net.PacketConn) (net.PacketConn, error) {
	return c.WrapPacketConnClient(ctx, pc, c.dest, c.dialer)
}

type clientHeader struct{ clientUDP }

func (clientHeader) HeaderConn() {}

func (e *xrayMasks) listenUDP(ctx context.Context, d C.Dialer, network, address string, remote netip.AddrPort) (net.PacketConn, error) {
	dest := xn.UDPDestination(xn.AnyIP, 0)
	if remote.IsValid() {
		dest = xn.DestinationFromAddr(net.UDPAddrFromAddrPort(remote))
	}
	dialer := maskDialer(d)
	layers := make([]internet.UDPMask, len(e.udp))
	for i, mask := range e.udp {
		a := clientUDP{mask, &dest, dialer}
		layers[i] = a
		if _, ok := mask.(interface{ HeaderConn() }); ok {
			layers[i] = clientHeader{a}
		}
	}
	var pc net.PacketConn
	if !ownsUDP(e.udp[len(e.udp)-1]) {
		var err error
		pc, err = d.ListenPacket(ctx, network, address, remote)
		if err != nil {
			return nil, err
		}
	} else if !remote.IsValid() {
		return nil, fmt.Errorf("finalmask: missing UDP destination")
	}
	wrapped, err := internet.NewFinalMask(nil, layers, nil).WrapUDPPacketConn(ctx, pc)
	if err != nil {
		return nil, err
	}
	return &maskPackets{PacketConn: wrapped}, nil
}

// Enforce the PacketConn contract even when a mask returns the untruncated
// payload length or drops an oversized datagram.
type maskPackets struct{ net.PacketConn }

func (c *maskPackets) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	return min(n, len(p)), addr, err
}
func (c *maskPackets) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	return n, err
}
