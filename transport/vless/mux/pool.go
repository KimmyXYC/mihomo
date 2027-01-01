package mux

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	defaultConcurrency = 8
	defaultIdleTimeout = 60 * time.Second
)

// Options configures a Mux.Cool client pool.
type Options struct {
	// Concurrency is the maximum number of concurrent logical streams per
	// physical carrier connection (default 8).
	Concurrency int
	// MaxReuseTimes caps the total number of logical streams a single physical
	// carrier will ever serve before draining (0 means unlimited).
	MaxReuseTimes int
	// IdleTimeout closes a carrier after it has had zero active streams for
	// this duration (default 60s).
	IdleTimeout time.Duration
}

// Pool multiplexes logical TCP streams over a pool of VLESS Mux.Cool carriers.
type Pool struct {
	dialCarrier func(context.Context) (net.Conn, error)
	opts        Options

	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	carriers []*carrier
	closed   bool
}

// NewPool creates a new Mux.Cool client pool using dialCarrier to open
// physical VLESS connections already prepared with DstAddr{Mux: true}.
func NewPool(opts Options, dialCarrier func(context.Context) (net.Conn, error)) *Pool {
	if opts.Concurrency <= 0 {
		opts.Concurrency = defaultConcurrency
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = defaultIdleTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Pool{
		dialCarrier: dialCarrier,
		opts:        opts,
		ctx:         ctx,
		cancel:      cancel,
	}
}

// DialContext opens a multiplexed logical TCP stream to target. The caller's
// ctx governs dialing and admission; once returned, the stream survives ctx
// cancellation until closed or the pool is shut down.
func (p *Pool) DialContext(ctx context.Context, target Target) (net.Conn, error) {
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Fast path: try to admit onto an existing live carrier with capacity.
	if s, err := p.tryAdmitExisting(target); s != nil || err != nil {
		if s != nil {
			return s, nil
		}
		// Existing carrier failed during write; fall through to open a fresh one.
	}

	// Slow path: open a fresh carrier without holding p.mu.
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	p.mu.Unlock()

	dialCtx, dialCancel := context.WithCancel(p.ctx)
	watchDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			dialCancel()
		case <-watchDone:
		}
	}()
	raw, err := p.dialCarrier(dialCtx)
	close(watchDone)
	dialCancel()
	if err != nil {
		return nil, err
	}

	c := newCarrier(p, raw)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = raw.Close()
		return nil, net.ErrClosed
	}
	p.carriers = append(p.carriers, c)
	p.mu.Unlock()

	go c.readLoop()

	s, err := c.openSession(target)
	if err != nil {
		c.fail(err)
		return nil, err
	}
	return s, nil
}

func (p *Pool) tryAdmitExisting(target Target) (*Session, error) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, net.ErrClosed
		}
		var chosen *carrier
		bestActive := p.opts.Concurrency + 1
		for _, c := range p.carriers {
			if c.canAdmit(p.opts.Concurrency, p.opts.MaxReuseTimes) {
				if active := c.activeCount(); active < bestActive {
					bestActive = active
					chosen = c
				}
			}
		}
		p.mu.Unlock()

		if chosen == nil {
			return nil, nil
		}
		s, err := chosen.openSession(target)
		if err == nil {
			return s, nil
		}
		if errors.Is(err, errCarrierFull) {
			continue
		}
		chosen.fail(err)
		return nil, err
	}
}

func (p *Pool) removeCarrier(target *carrier) {
	p.mu.Lock()
	for i, c := range p.carriers {
		if c == target {
			p.carriers[i] = p.carriers[len(p.carriers)-1]
			p.carriers[len(p.carriers)-1] = nil
			p.carriers = p.carriers[:len(p.carriers)-1]
			break
		}
	}
	p.mu.Unlock()
}

// Close shuts down the pool and all active physical carriers.
func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	carriers := p.carriers
	p.carriers = nil
	p.mu.Unlock()

	p.cancel()
	for _, c := range carriers {
		c.fail(net.ErrClosed)
	}
	return nil
}

var errCarrierFull = errors.New("mux: carrier full")

type carrier struct {
	pool *Pool
	conn net.Conn

	done      chan struct{}
	closeOnce sync.Once

	writeMu sync.Mutex

	mu          sync.Mutex
	sessions    map[uint16]*Session
	nextID      uint16
	totalOpened int
	dead        bool
	draining    bool
	idleTimer   *time.Timer
}

func newCarrier(p *Pool, conn net.Conn) *carrier {
	return &carrier{
		pool:     p,
		conn:     conn,
		done:     make(chan struct{}),
		sessions: make(map[uint16]*Session),
	}
}

func (c *carrier) activeCount() int {
	c.mu.Lock()
	n := len(c.sessions)
	c.mu.Unlock()
	return n
}

func (c *carrier) canAdmit(concurrency, maxReuse int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dead || c.draining {
		return false
	}
	if len(c.sessions) >= concurrency {
		return false
	}
	if maxReuse > 0 && c.totalOpened >= maxReuse {
		return false
	}
	return true
}

func (c *carrier) openSession(target Target) (*Session, error) {
	c.mu.Lock()
	if c.dead || c.draining {
		c.mu.Unlock()
		return nil, errCarrierFull
	}
	if len(c.sessions) >= c.pool.opts.Concurrency {
		c.mu.Unlock()
		return nil, errCarrierFull
	}
	if c.pool.opts.MaxReuseTimes > 0 && c.totalOpened >= c.pool.opts.MaxReuseTimes {
		c.draining = true
		c.mu.Unlock()
		return nil, errCarrierFull
	}

	// Pick an unused non-zero SessionID.
	var id uint16
	for tries := 0; tries < 65535; tries++ {
		c.nextID++
		if c.nextID == 0 {
			c.nextID = 1
		}
		if _, exists := c.sessions[c.nextID]; !exists {
			id = c.nextID
			break
		}
	}
	if id == 0 {
		c.mu.Unlock()
		return nil, errCarrierFull
	}

	s := newSession(id, c, target)
	c.sessions[id] = s
	c.totalOpened++
	if c.pool.opts.MaxReuseTimes > 0 && c.totalOpened >= c.pool.opts.MaxReuseTimes {
		c.draining = true
	}
	if c.idleTimer != nil {
		c.idleTimer.Stop()
		c.idleTimer = nil
	}
	c.mu.Unlock()

	frame, err := encodeNewFrame(id, target)
	if err != nil {
		c.removeSession(id)
		return nil, err
	}
	if err := c.writeRaw(frame); err != nil {
		c.removeSession(id)
		return nil, err
	}
	return s, nil
}

func (c *carrier) writeRaw(frame []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, err := c.conn.Write(frame)
	if err != nil {
		return err
	}
	if n != len(frame) {
		return io.ErrShortWrite
	}
	return nil
}

func (c *carrier) removeSession(id uint16) {
	c.mu.Lock()
	delete(c.sessions, id)
	remaining := len(c.sessions)
	draining := c.draining
	dead := c.dead
	if remaining == 0 && !dead {
		if draining {
			c.mu.Unlock()
			c.fail(io.EOF)
			return
		}
		if c.idleTimer != nil {
			c.idleTimer.Stop()
		}
		c.idleTimer = time.AfterFunc(c.pool.opts.IdleTimeout, func() {
			c.mu.Lock()
			if len(c.sessions) == 0 && !c.dead {
				c.draining = true
				c.mu.Unlock()
				c.fail(io.EOF)
				return
			}
			c.mu.Unlock()
		})
	}
	c.mu.Unlock()
}

func (c *carrier) getSession(id uint16) *Session {
	c.mu.Lock()
	s := c.sessions[id]
	c.mu.Unlock()
	return s
}

func (c *carrier) readLoop() {
	br := bufio.NewReaderSize(c.conn, 32*1024)
	for {
		hdr, err := readFrameHeader(br)
		if err != nil {
			c.fail(err)
			return
		}

		var payload []byte
		if hdr.Option&OptionData != 0 {
			payload, err = readFramePayload(br)
			if err != nil {
				c.fail(err)
				return
			}
		}

		switch hdr.Status {
		case StatusKeepAlive:
			continue
		case StatusKeep:
			if len(payload) > 0 {
				if s := c.getSession(hdr.SessionID); s != nil {
					s.pushData(payload)
				}
			}
		case StatusEnd:
			if s := c.getSession(hdr.SessionID); s != nil {
				if len(payload) > 0 {
					s.pushData(payload)
				}
				var endErr error
				if hdr.Option&OptionError != 0 {
					endErr = io.ErrUnexpectedEOF
				}
				s.closeRemote(endErr)
			}
		default:
			// Ignore unexpected New frames from server on client side.
		}
	}
}

func (c *carrier) fail(err error) {
	c.closeOnce.Do(func() {
		close(c.done)
		c.pool.removeCarrier(c)
		c.mu.Lock()
		c.dead = true
		if c.idleTimer != nil {
			c.idleTimer.Stop()
			c.idleTimer = nil
		}
		sessions := c.sessions
		c.sessions = nil
		c.mu.Unlock()

		_ = c.conn.Close()

		closeErr := err
		if closeErr == io.EOF {
			closeErr = nil
		}
		for _, s := range sessions {
			s.closeRemote(closeErr)
		}
	})
}
