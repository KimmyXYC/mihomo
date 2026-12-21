//go:build go1.27 && !legacy

package outbound

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"

	"github.com/metacubex/quic-go"
	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/transport/internet"
)

func testMasks(t *testing.T, s string) maskChain {
	t.Helper()
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(s), &raw))
	var b BasicOption
	require.NoError(t, b.ConfigureMasks(MaskOptions{FinalMask: raw}))
	return b.masks
}

func TestFinalMaskUDP(t *testing.T) {
	m := testMasks(t, `{"udp":[{"type":"header-custom","settings":{"client":[{"type":"str","packet":"UP"}],"server":[{"type":"str","packet":"DOWN"}]}},{"type":"salamander","settings":{"password":"local-only"}}]}`)
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer raw.Close()
	ctx := context.Background()
	server, err := internet.NewFinalMask(nil, m.engine.(*xrayMasks).udp, nil).WrapUDPPacketConn(ctx, raw)
	require.NoError(t, err)
	defer server.Close()
	d := m.dialer(dialer.NewDialer())
	remote := raw.LocalAddr().(*net.UDPAddr)
	for _, connected := range []bool{false, true} {
		var client net.Conn
		if connected {
			client, err = d.DialContext(ctx, "udp4", remote.String())
		} else {
			var pc net.PacketConn
			pc, err = d.ListenPacket(ctx, "udp4", "", remote.AddrPort())
			client = &packetStream{pc, remote}
		}
		require.NoError(t, err)
		defer client.Close()
		deadline := time.Now().Add(2 * time.Second)
		client.SetDeadline(deadline)
		server.SetDeadline(deadline)
		_, err = client.Write([]byte("request"))
		require.NoError(t, err)
		b := make([]byte, 4096)
		n, src, err := server.ReadFrom(b)
		require.NoError(t, err)
		require.Equal(t, "request", string(b[:n]))
		_, err = server.WriteTo([]byte("response"), src)
		require.NoError(t, err)
		n, err = client.Read(b)
		require.NoError(t, err)
		require.Equal(t, "response", string(b[:n]))
	}
}

func TestFinalMaskTCPRounds(t *testing.T) {
	m := testMasks(t, `{"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"str","packet":"A"}],[{"type":"str","packet":"B"}]],"servers":[[{"type":"str","packet":"X"}],[{"type":"str","packet":"Y"}]]}},{"type":"header-custom","settings":{"clients":[[{"type":"str","packet":"C"}]]}}]}`)
	for _, bad := range []bool{false, true} {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		a.SetDeadline(time.Now().Add(time.Second))
		b.SetDeadline(time.Now().Add(time.Second))
		c, err := m.engine.wrapTCP(context.Background(), dialer.NewDialer(), a, "127.0.0.1:443")
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() { _, err := c.Write([]byte("payload")); done <- err }()
		read := func(want string) {
			buf := make([]byte, len(want))
			_, err := io.ReadFull(b, buf)
			require.NoError(t, err)
			require.Equal(t, want, string(buf))
		}
		read("CA")
		_, err = b.Write([]byte("X"))
		require.NoError(t, err)
		read("B")
		if bad {
			_, err = b.Write([]byte("!"))
			require.NoError(t, err)
			require.Error(t, <-done)
		} else {
			_, err = b.Write([]byte("Y"))
			require.NoError(t, err)
			read("payload")
			require.NoError(t, <-done)
		}
	}
}

func TestFinalMaskQUIC(t *testing.T) {
	m := testMasks(t, `{"quicParams":{"congestion":"reno","initStreamReceiveWindow":32768,"maxConnectionReceiveWindow":262144,"maxIdleTimeout":20,"keepAlivePeriod":5,"disablePathMTUDiscovery":true,"maxIncomingStreams":17}}`)
	base := &quic.Config{MaxIncomingStreams: 42}
	q := m.quic.config(base)
	require.EqualValues(t, 42, base.MaxIncomingStreams)
	require.EqualValues(t, 17, q.MaxIncomingStreams)
	require.EqualValues(t, 32768, q.InitialStreamReceiveWindow)
	require.EqualValues(t, 262144, q.MaxConnectionReceiveWindow)
	require.Equal(t, 20*time.Second, q.MaxIdleTimeout)
	require.Equal(t, 5*time.Second, q.KeepAlivePeriod)
	require.True(t, q.DisablePathMTUDiscovery)
	require.Equal(t, "reno", m.quic.cc)
}
