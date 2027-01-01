package finalmask

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/randv2"
)

func init() {
	RegisterUDP("udphop", buildUDPHopUDP, true)
}

type udpHopMask struct {
	local       bool
	remote      bool
	remoteOnce  bool
	intervalMin int64
	intervalMax int64
	remoteIPs   []netip.Prefix
	remotePorts []uint16
}

func buildUDPHopUDP(raw json.RawMessage) (UDPMask, error) {
	var cfg struct {
		Mode        string          `json:"mode"`
		Interval    IntRange        `json:"interval"`
		RemoteIPs   []string        `json:"remoteIPs"`
		RemotePorts json.RawMessage `json:"remotePorts"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	var m udpHopMask
	if strings.TrimSpace(cfg.Mode) == "" {
		return nil, fmt.Errorf("udphop: mode is required")
	}
	for _, part := range strings.Split(cfg.Mode, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "intervallocal":
			m.local = true
		case "intervalremote":
			m.remote = true
		case "perconnremote":
			m.remoteOnce = true
		default:
			return nil, fmt.Errorf("udphop: invalid mode %q", part)
		}
	}
	for _, s := range cfg.RemoteIPs {
		if p, err := netip.ParsePrefix(s); err == nil {
			m.remoteIPs = append(m.remoteIPs, p)
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			m.remoteIPs = append(m.remoteIPs, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		return nil, fmt.Errorf("udphop: invalid ip %q", s)
	}
	ports, err := ParsePorts(cfg.RemotePorts)
	if err != nil {
		return nil, fmt.Errorf("udphop: %w", err)
	}
	m.remotePorts = ports
	if !cfg.Interval.Set || (cfg.Interval.From == 0 && cfg.Interval.To == 0) {
		m.intervalMin, m.intervalMax = 30, 30
	} else {
		m.intervalMin, m.intervalMax = cfg.Interval.From, cfg.Interval.To
	}
	if m.intervalMin < 5 {
		return nil, fmt.Errorf("udphop: interval must be at least 5 seconds")
	}
	return &m, nil
}

func (m *udpHopMask) OwnsSocket() bool { return true }

func (m *udpHopMask) pickRemote(base netip.AddrPort) netip.AddrPort {
	ip := base.Addr()
	port := base.Port()
	if len(m.remoteIPs) > 0 {
		ip = randPrefixAddr(m.remoteIPs[randv2.IntN(len(m.remoteIPs))])
	}
	if len(m.remotePorts) > 0 {
		port = m.remotePorts[randv2.IntN(len(m.remotePorts))]
	}
	return netip.AddrPortFrom(ip, port)
}

func randPrefixAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	addr := p.Addr()
	bits := p.Bits()
	if addr.Is4() {
		a := addr.As4()
		hostBits := 32 - bits
		if hostBits > 0 {
			var v uint32
			for i := 0; i < 4; i++ {
				v = (v << 8) | uint32(a[i])
			}
			mask := (uint32(1) << hostBits) - 1
			v |= randv2.Uint32() & mask
			a = [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
		}
		return netip.AddrFrom4(a)
	}
	a := addr.As16()
	hostBits := 128 - bits
	for i := 15; i >= 0 && hostBits > 0; i-- {
		if hostBits >= 8 {
			a[i] = byte(randv2.Uint32())
			hostBits -= 8
		} else {
			mask := byte((1 << hostBits) - 1)
			a[i] |= byte(randv2.Uint32()) & mask
			hostBits = 0
		}
	}
	return netip.AddrFrom16(a)
}

func (m *udpHopMask) WrapPacketConn(ctx context.Context, _ net.PacketConn, remote netip.AddrPort, d C.Dialer, meta DialMeta) (net.PacketConn, error) {
	target := remote
	if m.remote || m.remoteOnce {
		target = m.pickRemote(remote)
	}
	cur, err := d.ListenPacket(ctx, "udp", "", target)
	if err != nil {
		return nil, err
	}
	parent := meta.OwnerCtx
	if parent == nil {
		parent = context.Background()
	}
	connCtx, cancel := context.WithCancel(parent)
	c := &udpHopConn{
		ctx:     connCtx,
		cancel:  cancel,
		dialer:  d,
		mask:    m,
		baseDst: remote,
		cur:     cur,
		curDst:  net.UDPAddrFromAddrPort(target),
		readCh:  make(chan hopPacket, 64),
	}
	c.wg.Add(1)
	go c.recvLoop(cur)
	if m.local || m.remote {
		c.wg.Add(1)
		go c.hopLoop()
	}
	return c, nil
}

type hopPacket struct {
	data []byte
	addr net.Addr
}

type udpHopConn struct {
	ctx     context.Context
	cancel  context.CancelFunc
	dialer  C.Dialer
	mask    *udpHopMask
	baseDst netip.AddrPort

	mu     sync.RWMutex
	cur    net.PacketConn
	prev   net.PacketConn
	curDst *net.UDPAddr
	closed bool

	readDeadlineMu sync.Mutex
	readDeadline   time.Time

	readCh chan hopPacket
	wg     sync.WaitGroup
}

func (c *udpHopConn) hopLoop() {
	defer c.wg.Done()
	nextInterval := func() time.Duration {
		return time.Duration(randInt64Between(c.mask.intervalMin, c.mask.intervalMax)) * time.Second
	}
	timer := time.NewTimer(nextInterval())
	defer timer.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-timer.C:
			c.hop()
			timer.Reset(nextInterval())
		}
	}
}

func (c *udpHopConn) hop() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	newDst := c.curDst.AddrPort()
	if c.mask.remote {
		newDst = c.mask.pickRemote(c.baseDst)
	}
	needNewSocket := c.mask.local
	c.mu.Unlock()

	if !needNewSocket {
		c.mu.Lock()
		if !c.closed {
			c.curDst = net.UDPAddrFromAddrPort(newDst)
		}
		c.mu.Unlock()
		return
	}

	pc, err := c.dialer.ListenPacket(c.ctx, "udp", "", newDst)
	if err != nil {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = pc.Close()
		return
	}
	oldPrev := c.prev
	c.prev = c.cur
	c.cur = pc
	c.curDst = net.UDPAddrFromAddrPort(newDst)
	c.mu.Unlock()

	if oldPrev != nil {
		_ = oldPrev.Close()
	}
	c.wg.Add(1)
	go c.recvLoop(pc)
}

func (c *udpHopConn) recvLoop(pc net.PacketConn) {
	defer c.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case c.readCh <- hopPacket{data: pkt, addr: addr}:
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *udpHopConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readDeadlineMu.Lock()
	deadline := c.readDeadline
	c.readDeadlineMu.Unlock()

	var timerCh <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return 0, nil, &timeoutError{}
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timerCh = t.C
	}

	select {
	case pkt := <-c.readCh:
		n := copy(p, pkt.data)
		// Present the original base destination to upper layers (e.g., quic-go)
		// so remote address changes remain transparent.
		return n, net.UDPAddrFromAddrPort(c.baseDst), nil
	case <-timerCh:
		return 0, nil, &timeoutError{}
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

func (c *udpHopConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return 0, net.ErrClosed
	}
	pc := c.cur
	dst := c.curDst
	c.mu.RUnlock()
	return pc.WriteTo(p, dst)
}

func (c *udpHopConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	cur := c.cur
	prev := c.prev
	c.mu.Unlock()

	c.cancel()
	var err error
	if cur != nil {
		err = cur.Close()
	}
	if prev != nil {
		_ = prev.Close()
	}
	c.wg.Wait()
	return err
}

func (c *udpHopConn) LocalAddr() net.Addr {
	c.mu.RLock()
	pc := c.cur
	c.mu.RUnlock()
	if pc != nil {
		return pc.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (c *udpHopConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *udpHopConn) SetReadDeadline(t time.Time) error {
	c.readDeadlineMu.Lock()
	c.readDeadline = t
	c.readDeadlineMu.Unlock()
	return nil
}

func (c *udpHopConn) SetWriteDeadline(t time.Time) error {
	c.mu.RLock()
	pc := c.cur
	c.mu.RUnlock()
	if pc != nil {
		return pc.SetWriteDeadline(t)
	}
	return nil
}

type timeoutError struct{}

func (*timeoutError) Error() string   { return "i/o timeout" }
func (*timeoutError) Timeout() bool   { return true }
func (*timeoutError) Temporary() bool { return true }
