package adapter

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/convert"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/vless"
	"github.com/metacubex/mihomo/transport/vless/encryption"
	vlessmux "github.com/metacubex/mihomo/transport/vless/mux"
)

func TestParseUserProvidedVLESSFinalMaskLink(t *testing.T) {
	link := "vless://de748f7d-1848-4fcc-a35c-d849dbfe4bf1@cn0-ipv4.pek.ddns.nxtrace.org:32022?encryption=mlkem768x25519plus.native.0rtt.GkpEosjc0mUSFx9Y6Xr0rbANwG1C0njVmw4caijopkE&security=none&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22header-custom%22%2C%22settings%22%3A%7B%22clients%22%3A%5B%5B%7B%22type%22%3A%22str%22%2C%22packet%22%3A%22SSH-2.0-PuTTY%5Cr%5Cn%22%7D%5D%5D%2C%22servers%22%3A%5B%5B%7B%22type%22%3A%22str%22%2C%22packet%22%3A%22SSH-2.0-PuTTY%5Cr%5Cn%22%7D%5D%5D%7D%7D%5D%7D&type=tcp&headerType=none#test2"

	proxies, err := convert.ConvertsV2Ray([]byte(link))
	if err != nil {
		t.Fatalf("ConvertsV2Ray failed: %v", err)
	}
	if len(proxies) != 1 {
		t.Fatalf("expected 1 proxy, got %d", len(proxies))
	}

	proxy, err := ParseProxy(proxies[0])
	if err != nil {
		t.Fatalf("ParseProxy failed: %v", err)
	}
	defer proxy.Close()

	if proxy.Name() != "test2" || proxy.Type() != C.Vless {
		t.Fatalf("unexpected proxy: name=%q type=%v", proxy.Name(), proxy.Type())
	}
}

func TestVLESSEncryptionAndHeaderCustomFinalMaskEndToEnd(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())

	encSrv, err := encryption.NewServer("mlkem768x25519plus.native.600s." + privB64)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	const sshBanner = "SSH-2.0-PuTTY\r\n"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvErr := make(chan error, 2)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// 1. Bidirectional header-custom handshake
				inBanner := make([]byte, len(sshBanner))
				if _, err := io.ReadFull(conn, inBanner); err != nil {
					srvErr <- err
					return
				}
				if string(inBanner) != sshBanner {
					srvErr <- io.ErrUnexpectedEOF
					return
				}
				if _, err := conn.Write([]byte(sshBanner)); err != nil {
					srvErr <- err
					return
				}
				// 2. VLESS Encryption handshake
				decConn, err := encSrv.Handshake(conn, nil)
				if err != nil {
					srvErr <- err
					return
				}
				// 3. Minimal VLESS TCP header parse
				var hdr [19]byte // version(1) + uuid(16) + addonsLen(1) + cmd(1)
				if _, err := io.ReadFull(decConn, hdr[:]); err != nil {
					srvErr <- err
					return
				}
				if hdr[0] != vless.Version || hdr[17] != 0 || hdr[18] != vless.CommandTCP {
					srvErr <- io.ErrUnexpectedEOF
					return
				}
				var portAtyp [3]byte
				if _, err := io.ReadFull(decConn, portAtyp[:]); err != nil {
					srvErr <- err
					return
				}
				switch portAtyp[2] {
				case vless.AtypIPv4:
					_, err = io.CopyN(io.Discard, decConn, 4)
				case vless.AtypIPv6:
					_, err = io.CopyN(io.Discard, decConn, 16)
				case vless.AtypDomainName:
					var l [1]byte
					if _, err = io.ReadFull(decConn, l[:]); err == nil {
						_, err = io.CopyN(io.Discard, decConn, int64(l[0]))
					}
				}
				if err != nil {
					srvErr <- err
					return
				}
				// VLESS response header: version(0) + addonsLen(0)
				if _, err := decConn.Write([]byte{0, 0}); err != nil {
					srvErr <- err
					return
				}
				_, _ = io.Copy(decConn, decConn)
			}(raw)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	proxy, err := ParseProxy(map[string]any{
		"name":       "vless-fm-e2e",
		"type":       "vless",
		"server":     host,
		"port":       port,
		"uuid":       "de748f7d-1848-4fcc-a35c-d849dbfe4bf1",
		"network":    "tcp",
		"tls":        false,
		"encryption": "mlkem768x25519plus.native.0rtt." + pubB64,
		"finalmask": map[string]any{
			"tcp": []any{
				map[string]any{
					"type": "header-custom",
					"settings": map[string]any{
						"clients": []any{[]any{map[string]any{"type": "str", "packet": sshBanner}}},
						"servers": []any{[]any{map[string]any{"type": "str", "packet": sshBanner}}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ParseProxy failed: %v", err)
	}
	defer proxy.Close()

	// Exercise two consecutive connections (initial + 0-RTT ticket reuse).
	for round := 0; round < 2; round++ {
		c, err := proxy.DialContext(context.Background(), &C.Metadata{
			NetWork: C.TCP,
			Host:    "echo.local",
			DstPort: 80,
		})
		if err != nil {
			t.Fatalf("round %d DialContext failed: %v", round, err)
		}
		msg := []byte("hello-vless-finalmask")
		if _, err := c.Write(msg); err != nil {
			c.Close()
			t.Fatalf("round %d Write failed: %v", round, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			c.Close()
			t.Fatalf("round %d ReadFull failed: %v", round, err)
		}
		c.Close()
		if !bytes.Equal(got, msg) {
			t.Fatalf("round %d got %q, want %q", round, got, msg)
		}
	}

	select {
	case err := <-srvErr:
		t.Fatalf("server error: %v", err)
	default:
	}
}

func TestVLESSMuxWithFinalMaskAndValidation(t *testing.T) {
	// 1. Validation: mux + flow rejected
	if _, err := ParseProxy(map[string]any{
		"name": "bad-flow", "type": "vless", "server": "127.0.0.1", "port": 443,
		"uuid": "de748f7d-1848-4fcc-a35c-d849dbfe4bf1", "flow": "xtls-rprx-vision",
		"mux": map[string]any{"enabled": true},
	}); err == nil || !strings.Contains(err.Error(), "flow") {
		t.Fatalf("expected mux+flow error, got %v", err)
	}

	// 2. Validation: mux + smux rejected
	if _, err := ParseProxy(map[string]any{
		"name": "bad-smux", "type": "vless", "server": "127.0.0.1", "port": 443,
		"uuid": "de748f7d-1848-4fcc-a35c-d849dbfe4bf1",
		"mux":  map[string]any{"enabled": true},
		"smux": map[string]any{"enabled": true},
	}); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected mux+smux error, got %v", err)
	}

	// 3. Validation: mux + non-tcp rejected
	if _, err := ParseProxy(map[string]any{
		"name": "bad-ws", "type": "vless", "server": "127.0.0.1", "port": 443,
		"uuid": "de748f7d-1848-4fcc-a35c-d849dbfe4bf1", "network": "ws",
		"mux": map[string]any{"enabled": true},
	}); err == nil {
		t.Fatalf("expected mux+ws error")
	}

	// 4. End-to-end VLESS Mux.Cool + FinalMask header-custom loopback
	const banner = "SSH-2.0-PuTTY\r\n"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// FinalMask handshake
		in := make([]byte, len(banner))
		if _, err := io.ReadFull(conn, in); err != nil || string(in) != banner {
			return
		}
		if _, err := conn.Write([]byte(banner)); err != nil {
			return
		}
		// VLESS CommandMux header: version(1)+uuid(16)+addonsLen(1)+cmd(1)
		var vhdr [19]byte
		if _, err := io.ReadFull(conn, vhdr[:]); err != nil || vhdr[18] != vless.CommandMux {
			return
		}
		if _, err := conn.Write([]byte{0, 0}); err != nil {
			return
		}
		// Minimal Mux.Cool echo loop
		br := bufio.NewReader(conn)
		for {
			var ml [2]byte
			if _, err := io.ReadFull(br, ml[:]); err != nil {
				return
			}
			meta := make([]byte, binary.BigEndian.Uint16(ml[:]))
			if _, err := io.ReadFull(br, meta); err != nil {
				return
			}
			id := binary.BigEndian.Uint16(meta[0:2])
			status := meta[2]
			opt := meta[3]
			var payload []byte
			if opt&vlessmux.OptionData != 0 {
				var pl [2]byte
				if _, err := io.ReadFull(br, pl[:]); err != nil {
					return
				}
				payload = make([]byte, binary.BigEndian.Uint16(pl[:]))
				if _, err := io.ReadFull(br, payload); err != nil {
					return
				}
			}
			if status == vlessmux.StatusKeep && len(payload) > 0 {
				resp := make([]byte, 8+len(payload))
				binary.BigEndian.PutUint16(resp[0:2], 4)
				binary.BigEndian.PutUint16(resp[2:4], id)
				resp[4] = vlessmux.StatusKeep
				resp[5] = vlessmux.OptionData
				binary.BigEndian.PutUint16(resp[6:8], uint16(len(payload)))
				copy(resp[8:], payload)
				if _, err := conn.Write(resp); err != nil {
					return
				}
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	proxy, err := ParseProxy(map[string]any{
		"name":    "vless-mux-fm",
		"type":    "vless",
		"server":  host,
		"port":    port,
		"uuid":    "de748f7d-1848-4fcc-a35c-d849dbfe4bf1",
		"network": "tcp",
		"mux":     map[string]any{"enabled": true, "concurrency": 4, "max-reuse-times": 10},
		"finalmask": map[string]any{
			"tcp": []any{
				map[string]any{
					"type": "header-custom",
					"settings": map[string]any{
						"clients": []any{[]any{map[string]any{"type": "str", "packet": banner}}},
						"servers": []any{[]any{map[string]any{"type": "str", "packet": banner}}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ParseProxy failed: %v", err)
	}
	defer proxy.Close()

	// Two logical streams over one physical carrier (server only calls Accept once!).
	for i := 0; i < 2; i++ {
		c, err := proxy.DialContext(context.Background(), &C.Metadata{
			NetWork: C.TCP,
			DstIP:   netip.MustParseAddr("127.0.0.1"),
			DstPort: uint16(8000 + i),
		})
		if err != nil {
			t.Fatalf("stream %d DialContext failed: %v", i, err)
		}
		msg := []byte("mux-stream-" + strconv.Itoa(i))
		if _, err := c.Write(msg); err != nil {
			c.Close()
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			c.Close()
			t.Fatal(err)
		}
		c.Close()
		if !bytes.Equal(got, msg) {
			t.Fatalf("stream %d got %q, want %q", i, got, msg)
		}
	}
}
