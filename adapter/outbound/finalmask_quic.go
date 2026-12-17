package outbound

import (
	"time"

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/tuic/common"
	"github.com/metacubex/quic-go"
	cc "github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/sing-quic/hysteria2/congestion"
)

type maskQUIC struct {
	stream, maxStream, conn, maxConn, up, down uint64
	idle, keepAlive, streams                   int64
	debug, noLossComp                          bool
	noPMTU, noGSO                              bool
	cc, profile                                string
}

func (q *maskQUIC) config(c *quic.Config) *quic.Config {
	if q == nil {
		return c
	}
	if c == nil {
		c = new(quic.Config)
	} else {
		c = c.Clone()
	}
	if q.stream != 0 {
		c.InitialStreamReceiveWindow = q.stream
	}
	if q.maxStream != 0 {
		c.MaxStreamReceiveWindow = q.maxStream
	}
	if q.conn != 0 {
		c.InitialConnectionReceiveWindow = q.conn
	}
	if q.maxConn != 0 {
		c.MaxConnectionReceiveWindow = q.maxConn
	}
	if q.streams != 0 {
		c.MaxIncomingStreams = q.streams
	}
	if q.idle != 0 {
		c.MaxIdleTimeout = time.Duration(q.idle) * time.Second
	}
	if q.keepAlive != 0 {
		c.KeepAlivePeriod = time.Duration(q.keepAlive) * time.Second
	}
	if q.noPMTU {
		c.DisablePathMTUDiscovery = true
	}
	return c
}

func (q *maskQUIC) congestion(c *quic.Conn) bool {
	if q == nil {
		return false
	}
	switch q.cc {
	case "reno":
		common.SetCongestionController(c, "new_reno", 0, "")
	case "", "bbr":
		common.SetCongestionController(c, "bbr", 0, q.profile)
	case "force-brutal":
		sender := congestion.NewBrutalSender(q.up, q.debug, log.SingLogger)
		if q.noLossComp {
			// The extended congestion callback adjusts the rate according to loss.
			// Expose only the base callbacks when a fixed sending rate is requested.
			c.SetCongestionControl(struct{ cc.CongestionControl }{sender})
		} else {
			c.SetCongestionControl(sender)
		}
	default:
		return false
	}
	return true
}
