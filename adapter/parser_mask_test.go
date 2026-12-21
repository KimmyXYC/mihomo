package adapter

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

func TestMaskParser(t *testing.T) {
	for _, bad := range []map[string]any{
		{"tls-fragment": true, "tls-record-fragment": true},
		{"tls-fragment-fallback-delay": "-1s"},
		{"fragment": map[string]any{"enabled": true, "length": "0"}},
		{"finalmask": map[string]any{"tcp": []any{map[string]any{"type": "bad"}}}},
		{"finalmask": map[string]any{"tcp": []any{map[string]any{"type": "fragment", "settings": map[string]any{"lengths": []any{0}}}}}},
	} {
		bad["type"] = "direct"
		bad["name"] = "test"
		_, err := ParseProxy(bad)
		require.Error(t, err)
	}
}

func TestMaskTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.TLS.ServerName) }))
	defer srv.Close()
	addr := netip.MustParseAddrPort(srv.Listener.Addr().String())
	for name, opts := range map[string]map[string]any{
		"record":    {"tls-record-fragment": true},
		"segment":   {"tls-fragment": true, "tls-fragment-fallback-delay": "1ms"},
		"fragment":  {"fragment": map[string]any{"enabled": true, "length": 20, "interval": 0}},
		"finalmask": {"finalmask": map[string]any{"tcp": []any{map[string]any{"type": "fragment", "settings": map[string]any{"lengths": []any{0, 4, 25}, "delays": []any{0}, "max-split": 5}}}}},
	} {
		t.Run(name, func(t *testing.T) {
			opts["type"] = "direct"
			opts["name"] = "test"
			p, err := ParseProxy(opts)
			require.NoError(t, err)
			defer p.Close()
			tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return p.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: addr.Addr(), DstPort: addr.Port()})
			}}
			defer tr.CloseIdleConnections()
			client := http.Client{Transport: tr, Timeout: 3 * time.Second}
			resp, err := client.Get("https://example.test/")
			require.NoError(t, err)
			defer resp.Body.Close()
			data, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, "example.test", string(data))
		})
	}
}

func TestMaskHTTPProxy(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	addr := listener.Addr().(*net.TCPAddr)
	p, err := ParseProxy(map[string]any{
		"name": "masked", "type": "http", "server": "127.0.0.1", "port": addr.Port,
		"finalmask": map[string]any{"tcp": []any{
			map[string]any{"type": "header-custom", "settings": map[string]any{
				"clients": []any{[]any{map[string]any{"type": "hex", "packet": "6162"}, map[string]any{"type": "array", "packet": []any{99}}}},
			}},
		}},
	})
	require.NoError(t, err)
	defer p.Close()
	prefix := make(chan string, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, len("abcCONNECT"))
		io.ReadFull(c, b)
		prefix <- string(b)
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := p.DialContext(ctx, &C.Metadata{Host: "example.test", DstPort: 443, NetWork: C.TCP})
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, "abcCONNECT", <-prefix)
}
