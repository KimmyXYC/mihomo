package mux

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// runMockMuxServer simulates an Xray Mux.Cool server over raw TCP conn.
// For target port 1001 it echoes payloads; for port 1002 it immediately sends a
// server-speaks-first banner before echoing.
func runMockMuxServer(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	var writeMu sync.Mutex

	sendFrame := func(id uint16, status, opt byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		meta := make([]byte, 6)
		binary.BigEndian.PutUint16(meta[0:2], 4)
		binary.BigEndian.PutUint16(meta[2:4], id)
		meta[4] = status
		meta[5] = opt
		if opt&OptionData != 0 {
			meta = binary.BigEndian.AppendUint16(meta, uint16(len(payload)))
			meta = append(meta, payload...)
		}
		_, err := conn.Write(meta)
		return err
	}

	ports := make(map[uint16]uint16)
	for {
		var lenBuf [2]byte
		if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
			return
		}
		metaLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		meta := make([]byte, metaLen)
		if _, err := io.ReadFull(br, meta); err != nil {
			return
		}
		id := binary.BigEndian.Uint16(meta[0:2])
		status := meta[2]
		opt := meta[3]

		var payload []byte
		if opt&OptionData != 0 {
			var pLen [2]byte
			if _, err := io.ReadFull(br, pLen[:]); err != nil {
				return
			}
			payload = make([]byte, int(binary.BigEndian.Uint16(pLen[:])))
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
		}

		switch status {
		case StatusNew:
			port := binary.BigEndian.Uint16(meta[5:7])
			ports[id] = port
			if port == 1002 {
				_ = sendFrame(id, StatusKeep, OptionData, []byte("BANNER:"))
			}
			if len(payload) > 0 {
				_ = sendFrame(id, StatusKeep, OptionData, payload)
			}
		case StatusKeep:
			if len(payload) > 0 {
				_ = sendFrame(id, StatusKeep, OptionData, payload)
			}
		case StatusEnd:
			// Send tail bytes along with StatusEnd|OptionData on port 1003 to test tail delivery.
			if ports[id] == 1003 {
				_ = sendFrame(id, StatusEnd, OptionData, []byte("TAIL"))
			} else {
				_ = sendFrame(id, StatusEnd, 0, nil)
			}
			delete(ports, id)
		}
	}
}

func TestMuxPoolConcurrencyBannerTailAndReuse(t *testing.T) {
	var carriersOpened atomic.Int32

	pool := NewPool(Options{
		Concurrency:   2,
		MaxReuseTimes: 3,
		IdleTimeout:   200 * time.Millisecond,
	}, func(_ context.Context) (net.Conn, error) {
		carriersOpened.Add(1)
		c1, c2 := net.Pipe()
		go runMockMuxServer(c2)
		return c1, nil
	})
	defer pool.Close()

	// 1. Open 3 concurrent streams with Concurrency=2 -> requires 2 physical carriers.
	var wg sync.WaitGroup
	errCh := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := pool.DialContext(context.Background(), Target{Host: "example.com", Port: 1001})
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()

			msg := bytes.Repeat([]byte{byte('a' + idx)}, 20*1024) // spans multiple 8KB chunks
			go func() {
				_, _ = c.Write(msg)
			}()
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, msg) {
				errCh <- fmt.Errorf("stream %d payload mismatch", idx)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if carriersOpened.Load() < 2 {
		t.Fatalf("expected >= 2 carriers for 3 concurrent streams with concurrency=2, got %d", carriersOpened.Load())
	}

	// 2. Server-speaks-first (banner arrives before client writes).
	bannerConn, err := pool.DialContext(context.Background(), Target{IP: netip.MustParseAddr("127.0.0.1"), Port: 1002})
	if err != nil {
		t.Fatal(err)
	}
	banner := make([]byte, len("BANNER:"))
	if _, err := io.ReadFull(bannerConn, banner); err != nil {
		t.Fatalf("banner ReadFull: %v", err)
	}
	if string(banner) != "BANNER:" {
		t.Fatalf("got banner %q", banner)
	}
	_ = bannerConn.Close()

	// 3. Half-close + StatusEnd|OptionData tail delivery.
	tailConn, err := pool.DialContext(context.Background(), Target{IP: netip.MustParseAddr("::1"), Port: 1003})
	if err != nil {
		t.Fatal(err)
	}
	if err := tailConn.(*Session).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	tail, err := io.ReadAll(tailConn)
	if err != nil {
		t.Fatalf("ReadAll tail: %v", err)
	}
	if string(tail) != "TAIL" {
		t.Fatalf("got tail %q, want TAIL", tail)
	}
	_ = tailConn.Close()

	// 4. Dial context cancellation after admission must NOT kill established stream.
	dialCtx, cancel := context.WithCancel(context.Background())
	keepConn, err := pool.DialContext(dialCtx, Target{Host: "keep.test", Port: 1001})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := keepConn.Write([]byte("alive")); err != nil {
		t.Fatalf("write after dialCtx cancel failed: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(keepConn, buf); err != nil || string(buf) != "alive" {
		t.Fatalf("read after dialCtx cancel = (%q, %v)", buf, err)
	}
	_ = keepConn.Close()
}
