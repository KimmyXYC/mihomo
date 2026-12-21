package outbound

import (
	"io"
	"net"
	"testing"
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

func TestMaskChainOrder(t *testing.T) {
	var b BasicOption
	var o MaskOptions
	for _, s := range []string{"inner", "outer"} {
		o.FinalMask.TCP = append(o.FinalMask.TCP, FinalMaskLayer{Type: "header-custom", Settings: FinalMaskLayerSettings{Clients: [][]HeaderCustomPacket{{{Type: "str", Packet: s}}}}})
	}
	if err := b.ConfigureMasks(o); err != nil {
		t.Fatal(err)
	}
	raw := newRecordConn()
	c := b.masks.wrap(raw)
	for _, s := range []string{"X", "Y"} {
		if _, err := c.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if got := string(raw.total()); got != "innerouterXY" {
		t.Fatal(got)
	}
}
