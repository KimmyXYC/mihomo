package fragment

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func buildClientHelloRecord(sni string) []byte {
	sniBytes := []byte(sni)
	// server_name entry: name_type(1) + name_len(2) + name
	entry := make([]byte, 3+len(sniBytes))
	entry[0] = 0
	binary.BigEndian.PutUint16(entry[1:3], uint16(len(sniBytes)))
	copy(entry[3:], sniBytes)

	// server_name_list: list_len(2) + entry
	snList := make([]byte, 2+len(entry))
	binary.BigEndian.PutUint16(snList[0:2], uint16(len(entry)))
	copy(snList[2:], entry)

	// extension: type(2)=0x0000 + len(2) + snList
	ext := make([]byte, 4+len(snList))
	binary.BigEndian.PutUint16(ext[0:2], 0x0000)
	binary.BigEndian.PutUint16(ext[2:4], uint16(len(snList)))
	copy(ext[4:], snList)

	// ClientHello body: version(2) + random(32) + sid_len(1) + cs_len(2) + cs(2) + comp_len(1) + comp(1) + exts_len(2) + ext
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	// Handshake header: type=1(ClientHello) + uint24(len(body))
	hs := make([]byte, 4+len(body))
	hs[0] = 1
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS Record header: 0x16, 0x03, 0x01, uint16(len(hs))
	rec := make([]byte, 5+len(hs))
	rec[0] = tlsRecordHandshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

type recordConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *recordConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return len(p), nil
}

func TestSNIRecordFragment(t *testing.T) {
	hello := buildClientHelloRecord("example.org")
	rc := &recordConn{}
	fc := NewConn(rc, NewSNIConfig(true, 0))

	n, err := fc.Write(hello)
	if err != nil || n != len(hello) {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(hello))
	}
	if !fc.WriterReplaceable() {
		t.Fatalf("expected WriterReplaceable() after tlshello")
	}
	if len(rc.writes) != 1 {
		t.Fatalf("expected coalesced single write for zero-delay record split, got %d", len(rc.writes))
	}

	wire := rc.writes[0]
	// Reassemble the two TLS records and verify payload matches original handshake.
	var payload []byte
	records := 0
	for len(wire) > 0 {
		if len(wire) < 5 || wire[0] != tlsRecordHandshake {
			t.Fatalf("invalid TLS record header")
		}
		l := int(binary.BigEndian.Uint16(wire[3:5]))
		payload = append(payload, wire[5:5+l]...)
		wire = wire[5+l:]
		records++
	}
	if records != 2 {
		t.Fatalf("expected 2 TLS records, got %d", records)
	}
	if !bytes.Equal(payload, hello[5:]) {
		t.Fatalf("reassembled handshake mismatch")
	}
}

func TestSNISegmentFragment(t *testing.T) {
	hello := buildClientHelloRecord("example.org")
	rc := &recordConn{}
	fc := NewConn(rc, NewSNIConfig(false, time.Millisecond))

	n, err := fc.Write(hello)
	if err != nil || n != len(hello) {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(hello))
	}
	if len(rc.writes) != 2 {
		t.Fatalf("expected 2 segment writes, got %d", len(rc.writes))
	}
	joined := append(append([]byte(nil), rc.writes[0]...), rc.writes[1]...)
	if !bytes.Equal(joined, hello) {
		t.Fatalf("reassembled segment mismatch")
	}
}

func TestGenericFragmentRangeAndAllWrites(t *testing.T) {
	cfg, err := ParseConfig(Options{
		Packets:  "1-2",
		Lengths:  []string{"3", "4"},
		Interval: "0",
		MaxSplit: "2",
	})
	if err != nil {
		t.Fatalf("ParseConfig error: %v", err)
	}
	rc := &recordConn{}
	fc := NewConn(rc, cfg)

	if _, err := fc.Write([]byte("abcdefghij")); err != nil {
		t.Fatal(err)
	}
	if fc.WriterReplaceable() {
		t.Fatalf("should not be done after 1st write of 1-2")
	}
	if _, err := fc.Write([]byte("1234567890")); err != nil {
		t.Fatal(err)
	}
	if !fc.WriterReplaceable() {
		t.Fatalf("expected done after 2nd write")
	}
	if len(rc.writes) != 4 {
		t.Fatalf("expected 4 fragmented writes (2+2), got %d", len(rc.writes))
	}
	if string(rc.writes[0]) != "abc" || string(rc.writes[1]) != "defghij" {
		t.Fatalf("unexpected first split: %q, %q", rc.writes[0], rc.writes[1])
	}

	// FinalMask empty packets => AllWrites
	allCfg, err := ParseFinalMaskConfig(Options{
		Length: "2",
	})
	if err != nil {
		t.Fatalf("ParseFinalMaskConfig error: %v", err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	fPipe := NewConn(c1, allCfg)
	go func() {
		_, _ = fPipe.Write([]byte("hello"))
		_, _ = fPipe.Write([]byte("world"))
		_ = fPipe.Close()
	}()
	got, err := io.ReadAll(c2)
	if err != nil || string(got) != "helloworld" {
		t.Fatalf("ReadAll = (%q, %v), want helloworld", got, err)
	}
	if fPipe.WriterReplaceable() {
		t.Fatalf("AllWrites conn should never mark done")
	}
}
