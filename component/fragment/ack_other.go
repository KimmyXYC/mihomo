//go:build !linux

package fragment

import (
	"net"
	"time"
)

func waitSegment(_ *net.TCPConn, delay time.Duration) {
	time.Sleep(delay)
}
