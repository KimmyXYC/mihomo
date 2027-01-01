package mux

import (
	"io"
	"net"
	"sync"
	"time"
)

const sessionReadQueueLimit = 256 * 1024

type Session struct {
	id      uint16
	carrier *carrier
	remote  net.Addr

	mu            sync.Mutex
	chunks        [][]byte
	bufferedBytes int
	remoteClosed  bool
	localClosed   bool
	writeClosed   bool
	err           error
	readNotify    chan struct{}
	spaceNotify   chan struct{}

	readDeadlineMu sync.Mutex
	readDeadline   time.Time
}

func newSession(id uint16, c *carrier, target Target) *Session {
	return &Session{
		id:          id,
		carrier:     c,
		remote:      muxAddr(target.String()),
		readNotify:  make(chan struct{}, 1),
		spaceNotify: make(chan struct{}, 1),
	}
}

func (s *Session) signalRead() {
	select {
	case s.readNotify <- struct{}{}:
	default:
	}
}

func (s *Session) signalSpace() {
	select {
	case s.spaceNotify <- struct{}{}:
	default:
	}
}

// pushData appends inbound payload from the carrier read loop.
// Returns false if the session is already locally closed.
func (s *Session) pushData(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	for {
		s.mu.Lock()
		if s.localClosed || s.remoteClosed {
			s.mu.Unlock()
			return false
		}
		if s.bufferedBytes < sessionReadQueueLimit {
			s.chunks = append(s.chunks, data)
			s.bufferedBytes += len(data)
			s.mu.Unlock()
			s.signalRead()
			return true
		}
		s.mu.Unlock()

		// Backpressure: wait briefly for reader to drain or carrier to shut down.
		select {
		case <-s.spaceNotify:
		case <-s.carrier.done:
			return false
		}
	}
}

// closeRemote marks EOF (or error) from the remote peer while keeping any
// already-queued bytes readable.
func (s *Session) closeRemote(err error) {
	s.mu.Lock()
	if !s.remoteClosed {
		s.remoteClosed = true
		if err != nil && s.err == nil {
			s.err = err
		}
	}
	s.mu.Unlock()
	s.signalRead()
	s.signalSpace()
}

func (s *Session) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if len(s.chunks) > 0 {
			n := copy(p, s.chunks[0])
			if n == len(s.chunks[0]) {
				s.chunks[0] = nil
				s.chunks = s.chunks[1:]
				if len(s.chunks) == 0 {
					s.chunks = nil
				}
			} else {
				s.chunks[0] = s.chunks[0][n:]
			}
			s.bufferedBytes -= n
			s.mu.Unlock()
			s.signalSpace()
			return n, nil
		}
		if s.localClosed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		if s.remoteClosed {
			err := s.err
			s.mu.Unlock()
			if err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
		s.mu.Unlock()

		s.readDeadlineMu.Lock()
		deadline := s.readDeadline
		s.readDeadlineMu.Unlock()

		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, &timeoutError{}
			}
			t := time.NewTimer(d)
			timerCh = t.C
			select {
			case <-s.readNotify:
				t.Stop()
			case <-timerCh:
				return 0, &timeoutError{}
			}
			continue
		}

		<-s.readNotify
	}
}

func (s *Session) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	if s.localClosed || s.writeClosed {
		s.mu.Unlock()
		return 0, net.ErrClosed
	}
	s.mu.Unlock()

	written := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > maxChunkLen {
			chunkLen = maxChunkLen
		}
		frame := encodeDataFrame(s.id, p[:chunkLen])
		if err := s.carrier.writeRaw(frame); err != nil {
			return written, err
		}
		written += chunkLen
		p = p[chunkLen:]
	}
	return written, nil
}

func (s *Session) CloseWrite() error {
	s.mu.Lock()
	if s.writeClosed {
		s.mu.Unlock()
		return nil
	}
	s.writeClosed = true
	s.mu.Unlock()

	_ = s.carrier.writeRaw(encodeEndFrame(s.id, false))
	return nil
}

func (s *Session) Close() error {
	s.mu.Lock()
	alreadyClosed := s.localClosed
	needEnd := !s.writeClosed
	s.localClosed = true
	s.writeClosed = true
	s.chunks = nil
	s.bufferedBytes = 0
	s.mu.Unlock()

	s.signalRead()
	s.signalSpace()

	if alreadyClosed {
		return nil
	}
	if needEnd {
		_ = s.carrier.writeRaw(encodeEndFrame(s.id, false))
	}
	s.carrier.removeSession(s.id)
	return nil
}

func (s *Session) LocalAddr() net.Addr {
	return s.carrier.conn.LocalAddr()
}

func (s *Session) RemoteAddr() net.Addr {
	return s.remote
}

func (s *Session) SetDeadline(t time.Time) error {
	return s.SetReadDeadline(t)
}

func (s *Session) SetReadDeadline(t time.Time) error {
	s.readDeadlineMu.Lock()
	s.readDeadline = t
	s.readDeadlineMu.Unlock()
	s.signalRead()
	return nil
}

func (s *Session) SetWriteDeadline(_ time.Time) error {
	return nil
}

type muxAddr string

func (a muxAddr) Network() string { return "tcp" }
func (a muxAddr) String() string  { return string(a) }

type timeoutError struct{}

func (*timeoutError) Error() string   { return "i/o timeout" }
func (*timeoutError) Timeout() bool   { return true }
func (*timeoutError) Temporary() bool { return true }
