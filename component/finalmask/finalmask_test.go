package finalmask

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	sudokuobfs "github.com/metacubex/mihomo/transport/sudoku/obfs/sudoku"
)

type pipeDialer struct {
	tcpConn net.Conn
	udpPC   net.PacketConn
}

func (d *pipeDialer) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	return d.tcpConn, nil
}

func (d *pipeDialer) ListenPacket(_ context.Context, _, _ string, _ netip.AddrPort) (net.PacketConn, error) {
	if d.udpPC != nil {
		return d.udpPC, nil
	}
	return net.ListenPacket("udp", "127.0.0.1:0")
}

func TestHeaderCustomTCPBidirectionalAndTransform(t *testing.T) {
	opts := Options{
		FinalMask: map[string]any{
			"tcp": []any{
				map[string]any{
					"type": "header-custom",
					"settings": map[string]any{
						"clients": []any{
							[]any{
								map[string]any{"type": "str", "packet": "SSH-2.0-PuTTY\r\n"},
								map[string]any{"rand": 4, "capture": "nonce"},
							},
						},
						"servers": []any{
							[]any{
								map[string]any{"type": "str", "packet": "SSH-2.0-PuTTY\r\n"},
								map[string]any{
									"transform": map[string]any{
										"op": "be32",
										"args": []any{
											map[string]any{
												"transform": map[string]any{
													"op": "xor32",
													"args": []any{
														map[string]any{"reuse": "nonce"},
														map[string]any{"u64": uint64(0x11223344)},
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	chain, err := ParseOptions(opts)
	if err != nil {
		t.Fatalf("ParseOptions failed: %v", err)
	}
	defer chain.Close()

	clientRaw, serverRaw := net.Pipe()
	defer serverRaw.Close()

	dialer := chain.Dialer(&pipeDialer{tcpConn: clientRaw}, DialMeta{})
	conn, err := dialer.DialContext(context.Background(), "tcp", "127.0.0.1:443")
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	defer conn.Close()

	serverErr := make(chan error, 1)
	go func() {
		prefix := make([]byte, len("SSH-2.0-PuTTY\r\n"))
		if _, err := io.ReadFull(serverRaw, prefix); err != nil {
			serverErr <- err
			return
		}
		if string(prefix) != "SSH-2.0-PuTTY\r\n" {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		nonce := make([]byte, 4)
		if _, err := io.ReadFull(serverRaw, nonce); err != nil {
			serverErr <- err
			return
		}
		xored := binary.BigEndian.Uint32(nonce) ^ 0x11223344
		reply := append([]byte("SSH-2.0-PuTTY\r\n"), 0, 0, 0, 0)
		binary.BigEndian.PutUint32(reply[len(reply)-4:], xored)
		if _, err := serverRaw.Write(reply); err != nil {
			serverErr <- err
			return
		}
		// Echo payload after handshake
		buf := make([]byte, 5)
		if _, err := io.ReadFull(serverRaw, buf); err != nil {
			serverErr <- err
			return
		}
		_, err := serverRaw.Write(buf)
		serverErr <- err
	}()

	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull failed: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q, want hello", got)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server error: %v", err)
	}

	// Verify replaceable after handshake completes.
	if hc, ok := conn.(*headerCustomTCPConn); ok {
		if !hc.ReaderReplaceable() || !hc.WriterReplaceable() {
			t.Fatalf("expected headerCustomTCPConn to be replaceable after handshake")
		}
	}
}

func TestProxyProtocolTCP(t *testing.T) {
	opts := Options{
		FinalMask: map[string]any{
			"tcp": []any{
				map[string]any{"type": "proxy-protocol", "settings": map[string]any{"version": 1}},
			},
		},
	}
	chain, err := ParseOptions(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotCh := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 128)
		n, _ := c.Read(buf)
		gotCh <- string(buf[:n])
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddrPort("192.0.2.10:54321")
	ctx := WithSource(context.Background(), src)
	dialer := chain.Dialer(&pipeDialer{tcpConn: raw}, DialMeta{})
	c, err := dialer.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	header := <-gotCh
	if !bytes.HasPrefix([]byte(header), []byte("PROXY TCP4 192.0.2.10 127.0.0.1 54321 ")) {
		t.Fatalf("unexpected PROXY v1 header: %q", header)
	}
}

func TestSudokuTCPMask(t *testing.T) {
	opts := Options{
		FinalMask: map[string]any{
			"tcp": []any{
				map[string]any{
					"type": "sudoku",
					"settings": map[string]any{
						"password":   "secret-key",
						"ascii":      "prefer_entropy",
						"paddingMin": 0,
						"paddingMax": 0,
					},
				},
			},
		},
	}
	chain, err := ParseOptions(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Close()

	clientRaw, serverRaw := net.Pipe()
	defer serverRaw.Close()

	dialer := chain.Dialer(&pipeDialer{tcpConn: clientRaw}, DialMeta{})
	conn, err := dialer.DialContext(context.Background(), "tcp", "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	ts, err := sudokuobfs.NewTableSet("secret-key", "prefer_entropy", nil)
	if err != nil {
		t.Fatal(err)
	}
	serverConn := sudokuobfs.NewConn(serverRaw, ts.Candidates()[0], 0, 0, false)

	go func() {
		buf := make([]byte, 11)
		_, _ = io.ReadFull(serverConn, buf)
		_, _ = serverConn.Write(buf)
	}()

	if _, err := conn.Write([]byte("sudoku-test")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 11)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "sudoku-test" {
		t.Fatalf("got %q, want sudoku-test", got)
	}
}

func TestUDPMasksSalamanderHeaderCustomMkcpNoiseUDPHop(t *testing.T) {
	// 1. Salamander + header-custom + mkcp-legacy roundtrip on loopback UDP
	for _, tc := range []struct {
		name string
		udp  []any
	}{
		{
			name: "salamander",
			udp:  []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": "test-password"}}},
		},
		{
			name: "header-custom-udp",
			udp: []any{map[string]any{"type": "header-custom", "settings": map[string]any{
				"client": []any{map[string]any{"type": "hex", "packet": "cafebabe"}},
				"server": []any{map[string]any{"type": "hex", "packet": "cafebabe"}},
			}}},
		},
		{
			name: "mkcp-aes128gcm",
			udp:  []any{map[string]any{"type": "mkcp-legacy", "settings": map[string]any{"encryption": "aes-128-gcm", "value": "pw"}}},
		},
		{
			name: "mkcp-original",
			udp:  []any{map[string]any{"type": "mkcp-legacy", "settings": map[string]any{"encryption": "original"}}},
		},
		{
			name: "mkcp-srtp",
			udp:  []any{map[string]any{"type": "mkcp-legacy", "settings": map[string]any{"header": "srtp"}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, err := ParseOptions(Options{FinalMask: map[string]any{"udp": tc.udp}})
			if err != nil {
				t.Fatal(err)
			}
			defer chain.Close()

			srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer srvRaw.Close()

			// Wrap server side with the same symmetric mask for echo verification.
			srvPC, err := chain.Dialer(&pipeDialer{udpPC: srvRaw}, DialMeta{}).ListenPacket(context.Background(), "udp", "", netip.AddrPort{})
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				buf := make([]byte, 2048)
				n, addr, err := srvPC.ReadFrom(buf)
				if err == nil {
					_, _ = srvPC.WriteTo(buf[:n], addr)
				}
			}()

			cliPC, err := chain.Dialer(&pipeDialer{}, DialMeta{}).ListenPacket(context.Background(), "udp", "", srvRaw.LocalAddr().(*net.UDPAddr).AddrPort())
			if err != nil {
				t.Fatal(err)
			}
			defer cliPC.Close()

			payload := []byte("hello-udp-mask")
			if _, err := cliPC.WriteTo(payload, srvRaw.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			_ = cliPC.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 128)
			n, _, err := cliPC.ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf[:n], payload) {
				t.Fatalf("got %q, want %q", buf[:n], payload)
			}
		})
	}

	// 2. Noise exp works; Lua script is rejected
	if _, err := ParseOptions(Options{FinalMask: map[string]any{
		"udp": []any{map[string]any{"type": "noise", "settings": map[string]any{"script": "return 1"}}},
	}}); err == nil {
		t.Fatalf("expected noise Lua script to be rejected")
	}
	if _, err := ParseOptions(Options{FinalMask: map[string]any{
		"udp": []any{map[string]any{"type": "noise", "settings": map[string]any{
			"noise": []any{map[string]any{"type": "exp", "packet": "<b deadbeef><r 4><rc 2><rd 2><t><c><n>"}},
		}}},
	}}); err != nil {
		t.Fatalf("expected valid noise exp, got: %v", err)
	}

	// 3. UDPHop must be last layer and stops cleanly on Close()
	if _, err := ParseOptions(Options{FinalMask: map[string]any{
		"udp": []any{
			map[string]any{"type": "udphop", "settings": map[string]any{"mode": "intervallocal", "interval": 5}},
			map[string]any{"type": "salamander", "settings": map[string]any{"password": "abcd"}},
		},
	}}); err == nil {
		t.Fatalf("expected udphop not-last error")
	}
	hopChain, err := ParseOptions(Options{FinalMask: map[string]any{
		"udp": []any{
			map[string]any{"type": "udphop", "settings": map[string]any{"mode": "intervallocal", "interval": 5}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	hopPC, err := hopChain.Dialer(&pipeDialer{}, DialMeta{Prefer: C.IPv4Only}).ListenPacket(context.Background(), "udp", "", netip.MustParseAddrPort("127.0.0.1:12345"))
	if err != nil {
		t.Fatal(err)
	}
	hopChain.Close()
	if err := hopPC.Close(); err != nil {
		t.Fatalf("hopPC Close: %v", err)
	}
}

func TestQuicParamsAndAliases(t *testing.T) {
	chain, err := ParseOptions(Options{
		FinalMask: map[string]any{
			"quic-params": map[string]any{
				"congestion":                    "force-brutal",
				"brutalUp":                      "100 Mbps",
				"brutalDisableLossCompensation": true,
				"maxIdleTimeout":                30,
				"keepAlivePeriod":               10,
				"disablePathMTUDiscovery":       true,
				"disableGSO":                    true,
				"initStreamReceiveWindow":       65536,
			},
		},
	})
	if err != nil {
		t.Fatalf("ParseOptions failed: %v", err)
	}
	q := chain.QUIC()
	if q == nil || q.Congestion != "force-brutal" || q.BrutalUp != 12500000 || !q.DisableGSO || !q.BrutalDisableLossCompensation {
		t.Fatalf("unexpected QuicParams: %+v", q)
	}
	qc := q.Config(nil)
	if qc.MaxIdleTimeout != 30*time.Second || qc.KeepAlivePeriod != 10*time.Second || !qc.DisablePathMTUDiscovery || qc.InitialStreamReceiveWindow != 65536 {
		t.Fatalf("unexpected quic.Config: %+v", qc)
	}
}
