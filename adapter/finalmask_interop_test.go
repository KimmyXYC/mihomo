//go:build go1.27 && !legacy

package adapter

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/convert"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// Set XRAY_BIN to exercise the complete subscription -> VLESS -> Xray path.
func TestFinalMaskXrayVLESS(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN is not set")
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	const uuid = "bf19e85b-46e0-4df2-9a56-36f185a0bcdb"
	const fm = `{"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"str","packet":"SSH-2.0-PuTTY\r\n"}]],"servers":[[{"type":"str","packet":"SSH-2.0-PuTTY\r\n"}]]}}]}`
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); c.SetDeadline(time.Now().Add(5 * time.Second)); io.Copy(c, c) }()
		}
	}()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg := fmt.Sprintf(`{"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":"%s"}],"decryption":"mlkem768x25519plus.native.600s.%s"},"streamSettings":{"network":"tcp","finalmask":%s}}],"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.1"]},{"action":"block"}]}}]}`, port, uuid, enc(key.Bytes()), fm)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "run", "-c", "stdin:")
	cmd.Stdin = bytes.NewBufferString(cfg)
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	require.NoError(t, cmd.Start())
	defer func() {
		cancel()
		cmd.Wait()
		if t.Failed() {
			t.Log(logs.String())
		}
	}()
	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}, 3*time.Second, 50*time.Millisecond)
	link := fmt.Sprintf("vless://%s@%s?encryption=mlkem768x25519plus.native.0rtt.%s&security=none&fm=%s&type=tcp&headerType=none#local", uuid, addr, enc(key.PublicKey().Bytes()), url.QueryEscape(fm))
	nodes, err := convert.ConvertsV2Ray([]byte(link))
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	p, err := ParseProxy(nodes[0])
	require.NoError(t, err)
	defer p.Close()
	dest := netip.MustParseAddrPort(echo.Addr().String())
	for i := 0; i < 2; i++ {
		conn, err := p.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: dest.Addr(), DstPort: dest.Port()})
		require.NoError(t, err)
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		payload := []byte(fmt.Sprintf("echo-%d", i))
		_, err = conn.Write(payload)
		require.NoError(t, err)
		reply := make([]byte, len(payload))
		_, err = io.ReadFull(conn, reply)
		conn.Close()
		require.NoError(t, err)
		require.Equal(t, payload, reply)
	}
}
