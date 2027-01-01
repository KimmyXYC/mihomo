package finalmask

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/fragment"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

// Options are the outbound-level mask and fragmentation configuration fields.
type Options struct {
	FinalMask any `proxy:"finalmask,omitempty"`
	Fragment  struct {
		Enabled bool `proxy:"enabled,omitempty"`
		fragment.Options
	} `proxy:"fragment,omitempty"`
	TLSFragment       bool   `proxy:"tls-fragment,omitempty"`
	TLSRecordFragment bool   `proxy:"tls-record-fragment,omitempty"`
	Delay             string `proxy:"tls-fragment-fallback-delay,omitempty"`
}

// DialMeta carries outbound context into mask wrappers.
type DialMeta struct {
	OwnerCtx context.Context
	Source   netip.AddrPort
	Prefer   C.DNSPrefer
	Resolver resolver.Resolver
	ViaProxy bool
}

// TCPMask wraps an outbound TCP connection.
type TCPMask interface {
	WrapConn(ctx context.Context, conn net.Conn, address string, d C.Dialer, meta DialMeta) (net.Conn, error)
}

// UDPMask wraps an outbound UDP PacketConn (or creates one if OwnsSocket is true).
type UDPMask interface {
	OwnsSocket() bool
	WrapPacketConn(ctx context.Context, pc net.PacketConn, remote netip.AddrPort, d C.Dialer, meta DialMeta) (net.PacketConn, error)
}

type (
	TCPBuilder func(settings json.RawMessage) (TCPMask, error)
	UDPBuilder func(settings json.RawMessage) (UDPMask, error)
)

type tcpEntry struct {
	build   TCPBuilder
	trusted bool
}

type udpEntry struct {
	build   UDPBuilder
	trusted bool
}

var (
	registryMu  sync.RWMutex
	tcpRegistry = map[string]tcpEntry{}
	udpRegistry = map[string]udpEntry{}
)

// RegisterTCP registers a TCP FinalMask layer builder. safeForSubscription
// indicates whether the layer is safe to import automatically from untrusted
// share links (fm= query parameter).
func RegisterTCP(name string, build TCPBuilder, safeForSubscription bool) {
	registryMu.Lock()
	defer registryMu.Unlock()
	tcpRegistry[strings.ToLower(name)] = tcpEntry{build: build, trusted: safeForSubscription}
}

// RegisterUDP registers a UDP FinalMask layer builder.
func RegisterUDP(name string, build UDPBuilder, safeForSubscription bool) {
	registryMu.Lock()
	defer registryMu.Unlock()
	udpRegistry[strings.ToLower(name)] = udpEntry{build: build, trusted: safeForSubscription}
}

type sourceCtxKey struct{}

// WithSource attaches the original inbound source address to ctx so layers
// such as proxy-protocol can forward it.
func WithSource(ctx context.Context, src netip.AddrPort) context.Context {
	if !src.IsValid() {
		return ctx
	}
	return context.WithValue(ctx, sourceCtxKey{}, src)
}

// SourceFromContext extracts the source address attached by WithSource.
func SourceFromContext(ctx context.Context) netip.AddrPort {
	if ctx == nil {
		return netip.AddrPort{}
	}
	src, _ := ctx.Value(sourceCtxKey{}).(netip.AddrPort)
	return src
}

type rawConfig struct {
	TCP        []rawLayer      `json:"tcp"`
	UDP        []rawLayer      `json:"udp"`
	QuicParams json.RawMessage `json:"quicParams"`
}

type rawLayer struct {
	Type     string          `json:"type"`
	Settings json.RawMessage `json:"settings"`
}

// NormalizeJSON converts legacy hyphen/snake aliases to Xray's JSON field
// names without rewriting opaque string values.
func NormalizeJSON(v any) any {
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
			if _, exists := v[key]; !exists || key == k {
				out[key] = NormalizeJSON(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = NormalizeJSON(x)
		}
		return out
	default:
		return v
	}
}

// Chain holds the compiled TCP/UDP mask layers and QUIC overrides for one outbound.
type Chain struct {
	ctx    context.Context
	cancel context.CancelFunc

	// tcp holds layers ordered from outermost (application) to innermost (socket).
	tcp  []TCPMask
	udp  []UDPMask
	quic *QuicParams
}

// ParseOptions parses outbound mask and fragmentation options into a Chain.
// Returns (nil, nil) when no mask or fragmentation feature is configured.
func ParseOptions(o Options) (*Chain, error) {
	var tcp []TCPMask
	var udp []UDPMask
	var quic *QuicParams

	// Independent SNI and generic fragmentation run before FinalMask on writes
	// (outermost layers).
	if o.TLSFragment && o.TLSRecordFragment {
		return nil, fmt.Errorf("tls-fragment and tls-record-fragment are mutually exclusive")
	}
	delay := 500 * time.Millisecond
	if o.Delay != "" {
		d, err := time.ParseDuration(o.Delay)
		if err != nil || d < 0 || d > 10*time.Second {
			return nil, fmt.Errorf("invalid tls-fragment-fallback-delay %q", o.Delay)
		}
		delay = d
	}
	if o.TLSFragment || o.TLSRecordFragment {
		tcp = append(tcp, &fragmentTCPMask{cfg: fragment.NewSNIConfig(o.TLSRecordFragment, delay)})
	}
	if o.Fragment.Enabled {
		cfg, err := fragment.ParseConfig(o.Fragment.Options)
		if err != nil {
			return nil, err
		}
		tcp = append(tcp, &fragmentTCPMask{cfg: cfg})
	}

	if o.FinalMask != nil {
		fmTCP, fmUDP, fmQUIC, err := parseFinalMask(o.FinalMask, false)
		if err != nil {
			return nil, fmt.Errorf("finalmask: %w", err)
		}
		tcp = append(tcp, fmTCP...)
		udp = append(udp, fmUDP...)
		quic = fmQUIC
	}

	if len(tcp) == 0 && len(udp) == 0 && quic == nil {
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Chain{
		ctx:    ctx,
		cancel: cancel,
		tcp:    tcp,
		udp:    udp,
		quic:   quic,
	}, nil
}

// ValidateUntrusted validates a FinalMask JSON object imported from an
// untrusted subscription share link (fm=). Only registered layers marked safe
// for subscription import are permitted.
func ValidateUntrusted(raw map[string]any) error {
	_, _, _, err := parseFinalMask(raw, true)
	return err
}

func parseFinalMask(raw any, untrusted bool) ([]TCPMask, []UDPMask, *QuicParams, error) {
	data, err := json.Marshal(NormalizeJSON(raw))
	if err != nil {
		return nil, nil, nil, err
	}
	var cfg rawConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, nil, nil, err
	}
	hasQuic := len(cfg.QuicParams) > 0 && strings.TrimSpace(string(cfg.QuicParams)) != "null"
	if cfg.TCP == nil && cfg.UDP == nil && !hasQuic && strings.TrimSpace(string(data)) != "{}" {
		return nil, nil, nil, fmt.Errorf("expected tcp, udp or quicParams")
	}

	registryMu.RLock()
	defer registryMu.RUnlock()

	var tcp []TCPMask
	for i, l := range cfg.TCP {
		entry, ok := tcpRegistry[strings.ToLower(strings.TrimSpace(l.Type))]
		if !ok {
			return nil, nil, nil, fmt.Errorf("tcp[%d]: unsupported mask %q", i, l.Type)
		}
		if untrusted && !entry.trusted {
			return nil, nil, nil, fmt.Errorf("tcp[%d]: mask %q is not permitted in subscription links", i, l.Type)
		}
		settings := l.Settings
		if len(settings) == 0 || strings.TrimSpace(string(settings)) == "null" {
			settings = json.RawMessage(`{}`)
		}
		m, err := entry.build(settings)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("tcp[%d] %s: %w", i, l.Type, err)
		}
		tcp = append(tcp, m)
	}

	var udp []UDPMask
	for i, l := range cfg.UDP {
		entry, ok := udpRegistry[strings.ToLower(strings.TrimSpace(l.Type))]
		if !ok {
			return nil, nil, nil, fmt.Errorf("udp[%d]: unsupported mask %q", i, l.Type)
		}
		if untrusted && !entry.trusted {
			return nil, nil, nil, fmt.Errorf("udp[%d]: mask %q is not permitted in subscription links", i, l.Type)
		}
		settings := l.Settings
		if len(settings) == 0 || strings.TrimSpace(string(settings)) == "null" {
			settings = json.RawMessage(`{}`)
		}
		m, err := entry.build(settings)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("udp[%d] %s: %w", i, l.Type, err)
		}
		if m.OwnsSocket() && i != len(cfg.UDP)-1 {
			return nil, nil, nil, fmt.Errorf("udp[%d]: %s must be the last layer", i, l.Type)
		}
		udp = append(udp, m)
	}

	var quic *QuicParams
	if hasQuic {
		q, err := parseQuicParams(cfg.QuicParams)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("quicParams: %w", err)
		}
		quic = q
	}

	return tcp, udp, quic, nil
}

// Close cancels the outbound-scoped OwnerCtx so background mask goroutines
// (such as udphop) exit cleanly when the proxy is closed or reloaded.
func (c *Chain) Close() {
	if c != nil && c.cancel != nil {
		c.cancel()
	}
}

// QUIC returns the parsed QUIC parameter overrides, or nil.
func (c *Chain) QUIC() *QuicParams {
	if c == nil {
		return nil
	}
	return c.quic
}

// HasMasks reports whether any TCP or UDP mask layer is configured.
func (c *Chain) HasMasks() bool {
	return c != nil && (len(c.tcp) > 0 || len(c.udp) > 0)
}

// Dialer wraps inner with the configured TCP/UDP mask layers and QUIC socket
// overrides. If no dial-time wrapping is needed, inner is returned unchanged.
func (c *Chain) Dialer(inner C.Dialer, meta DialMeta) C.Dialer {
	if c == nil || (len(c.tcp) == 0 && len(c.udp) == 0 && (c.quic == nil || !c.quic.DisableGSO)) {
		return inner
	}
	if meta.OwnerCtx == nil {
		meta.OwnerCtx = c.ctx
	}
	return &maskedDialer{
		Dialer: inner,
		chain:  c,
		meta:   meta,
	}
}

type maskedDialer struct {
	C.Dialer
	chain *Chain
	meta  DialMeta
}

func (d *maskedDialer) metaWithCtx(ctx context.Context) DialMeta {
	meta := d.meta
	if src := SourceFromContext(ctx); src.IsValid() {
		meta.Source = src
	}
	if meta.OwnerCtx == nil {
		meta.OwnerCtx = d.chain.ctx
	}
	return meta
}

func (d *maskedDialer) ListenPacket(ctx context.Context, network, address string, remote netip.AddrPort) (net.PacketConn, error) {
	if len(d.chain.udp) > 0 && isUDPNetwork(network) {
		return d.listenMaskedUDP(ctx, network, address, remote)
	}
	pc, err := d.Dialer.ListenPacket(ctx, network, address, remote)
	if err == nil && d.chain.quic != nil && d.chain.quic.DisableGSO {
		// Hide UDP offload methods from quic-go on this socket only.
		return struct{ net.PacketConn }{pc}, nil
	}
	return pc, err
}

func (d *maskedDialer) listenMaskedUDP(ctx context.Context, network, address string, remote netip.AddrPort) (net.PacketConn, error) {
	meta := d.metaWithCtx(ctx)
	udp := d.chain.udp
	last := udp[len(udp)-1]

	var pc net.PacketConn
	if !last.OwnsSocket() {
		var err error
		pc, err = d.Dialer.ListenPacket(ctx, network, address, remote)
		if err != nil {
			return nil, err
		}
	} else if !remote.IsValid() {
		return nil, fmt.Errorf("finalmask: missing UDP destination")
	}

	// Wrap from innermost (len-1, closest to socket) to outermost (0).
	for i := len(udp) - 1; i >= 0; i-- {
		next, err := udp[i].WrapPacketConn(ctx, pc, remote, d.Dialer, meta)
		if err != nil {
			if pc != nil {
				_ = pc.Close()
			}
			return nil, fmt.Errorf("finalmask.udp[%d]: %w", i, err)
		}
		pc = next
	}
	return &maskPackets{PacketConn: pc}, nil
}

func (d *maskedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if len(d.chain.udp) > 0 && isUDPNetwork(network) {
		meta := d.metaWithCtx(ctx)
		remote, err := ResolveRemote(ctx, address, meta)
		if err != nil {
			return nil, err
		}
		pc, err := d.ListenPacket(ctx, network, "", remote)
		if err != nil {
			return nil, err
		}
		return &packetStream{PacketConn: pc, remote: net.UDPAddrFromAddrPort(remote)}, nil
	}
	conn, err := d.Dialer.DialContext(ctx, network, address)
	if err != nil || !isTCPNetwork(network) || len(d.chain.tcp) == 0 {
		return conn, err
	}
	meta := d.metaWithCtx(ctx)
	// Wrap from innermost (len-1, closest to socket) to outermost (0).
	for i := len(d.chain.tcp) - 1; i >= 0; i-- {
		next, err := d.chain.tcp[i].WrapConn(ctx, conn, address, d.Dialer, meta)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("finalmask.tcp[%d]: %w", i, err)
		}
		conn = next
	}
	return conn, nil
}

// ResolveRemote resolves host:port using the outbound's resolver and IP version
// preference rather than bypassing them with the global default resolver.
func ResolveRemote(ctx context.Context, address string, meta DialMeta) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(address); err == nil {
		return ap, nil
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return netip.AddrPort{}, err
	}
	r := meta.Resolver
	if r == nil {
		r = resolver.DefaultResolver
	}
	var ip netip.Addr
	switch meta.Prefer {
	case C.IPv4Only:
		ip, err = resolver.ResolveIPv4WithResolver(ctx, host, r)
	case C.IPv6Only:
		ip, err = resolver.ResolveIPv6WithResolver(ctx, host, r)
	case C.IPv6Prefer:
		ip, err = resolver.ResolveIPv6WithResolver(ctx, host, r)
		if err != nil {
			ip, err = resolver.ResolveIPv4WithResolver(ctx, host, r)
		}
	default:
		ip, err = resolver.ResolveIPWithResolver(ctx, host, r)
	}
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.ParseAddrPort(net.JoinHostPort(ip.String(), portStr))
}

func isTCPNetwork(network string) bool {
	return network == "tcp" || network == "tcp4" || network == "tcp6"
}

func isUDPNetwork(network string) bool {
	return network == "udp" || network == "udp4" || network == "udp6"
}

type packetStream struct {
	net.PacketConn
	remote net.Addr
}

func (c *packetStream) RemoteAddr() net.Addr        { return c.remote }
func (c *packetStream) Read(b []byte) (int, error)  { n, _, err := c.ReadFrom(b); return n, err }
func (c *packetStream) Write(b []byte) (int, error) { return c.WriteTo(b, c.remote) }

// maskPackets enforces the net.PacketConn contract on wrapped sockets.
type maskPackets struct{ net.PacketConn }

func (c *maskPackets) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if n > len(p) {
		n = len(p)
	}
	return n, addr, err
}

func (c *maskPackets) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	return n, err
}
