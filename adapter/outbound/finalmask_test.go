//go:build !go1.27 || legacy

package outbound

import (
	"io"
	"net"
	"time"

	"github.com/metacubex/mihomo/common/utils"
)

// rangeOf is a small test helper for building utils.Range[int].
func rangeOf(start, end int) utils.Range[int] {
	return utils.NewRange(start, end)
}

// recordConn captures each Write as a separate byte slice. Used by tests in
// this package to inspect how a chain of layers actually chopped up the data.
type recordConn struct {
	writes [][]byte
	closed bool
}

func newRecordConn() *recordConn { return &recordConn{} }

func (r *recordConn) Read(p []byte) (int, error) { return 0, io.EOF }
func (r *recordConn) Write(p []byte) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	r.writes = append(r.writes, cp)
	return len(p), nil
}
func (r *recordConn) Close() error                     { r.closed = true; return nil }
func (r *recordConn) LocalAddr() net.Addr              { return nil }
func (r *recordConn) RemoteAddr() net.Addr             { return nil }
func (r *recordConn) SetDeadline(time.Time) error      { return nil }
func (r *recordConn) SetReadDeadline(time.Time) error  { return nil }
func (r *recordConn) SetWriteDeadline(time.Time) error { return nil }

func (r *recordConn) total() []byte {
	var out []byte
	for _, w := range r.writes {
		out = append(out, w...)
	}
	return out
}
