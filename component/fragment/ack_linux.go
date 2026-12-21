package fragment

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// Wait at most delay for outstanding data to be acknowledged. A very fast
// ACK can come from a local relay, so retain the fallback in that case.
func waitSegment(tcp *net.TCPConn, delay time.Duration) {
	if tcp == nil || delay <= 20*time.Millisecond {
		time.Sleep(delay)
		return
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		time.Sleep(delay)
		return
	}
	start := time.Now()
	for time.Since(start) < delay {
		var info *unix.TCPInfo
		err = raw.Control(func(fd uintptr) {
			info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		})
		if err != nil {
			return
		}
		elapsed := time.Since(start)
		if info == nil || (info.Unacked == 0 && info.Notsent_bytes == 0) {
			if info == nil || elapsed <= 20*time.Millisecond {
				time.Sleep(delay - elapsed)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}
