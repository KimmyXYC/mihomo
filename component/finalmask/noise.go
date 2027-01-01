package finalmask

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/randv2"
)

func init() {
	RegisterUDP("noise", buildNoiseUDP, true)
}

type noiseMask struct {
	resetMin int64
	resetMax int64
	items    []noiseItem
}

type noiseItem struct {
	randMin      int64
	randMax      int64
	randRangeMin int
	randRangeMax int
	packet       []byte
	segments     []noiseSegment
	delayMin     int64
	delayMax     int64
}

type noiseSegmentKind int

const (
	noiseSegBytes noiseSegmentKind = iota
	noiseSegRandom
	noiseSegRandomASCII
	noiseSegRandomDigit
	noiseSegTimestamp
	noiseSegCounter
	noiseSegNonce
)

type noiseSegment struct {
	kind    noiseSegmentKind
	bytes   []byte
	minSize int64
	maxSize int64
}

var noiseExpRe = regexp.MustCompile(`<\s*([a-z]+)(?:\s+([^>]*?))?\s*>`)

func buildNoiseUDP(raw json.RawMessage) (UDPMask, error) {
	var cfg struct {
		Reset  IntRange `json:"reset"`
		Script string   `json:"script"`
		Noise  []struct {
			Rand      IntRange        `json:"rand"`
			RandRange *IntRange       `json:"randRange"`
			Type      string          `json:"type"`
			Packet    json.RawMessage `json:"packet"`
			Delay     IntRange        `json:"delay"`
		} `json:"noise"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if cfg.Script != "" {
		return nil, fmt.Errorf("noise Lua script is disabled in native build")
	}
	items := make([]noiseItem, 0, len(cfg.Noise))
	for i, it := range cfg.Noise {
		trimmed := strings.TrimSpace(string(it.Packet))
		hasPacket := trimmed != "" && trimmed != "null"
		if hasPacket && it.Rand.To > 0 {
			return nil, fmt.Errorf("noise[%d]: packet and rand are mutually exclusive", i)
		}
		if strings.EqualFold(strings.TrimSpace(it.Type), "exp") {
			var exp string
			if err := json.Unmarshal(it.Packet, &exp); err != nil {
				return nil, fmt.Errorf("noise[%d]: exp packet must be a string", i)
			}
			segs, err := parseNoiseExp(exp)
			if err != nil {
				return nil, fmt.Errorf("noise[%d]: %w", i, err)
			}
			items = append(items, noiseItem{
				segments: segs,
				delayMin: it.Delay.From,
				delayMax: it.Delay.To,
			})
			continue
		}
		rMin, rMax := 0, 255
		if it.RandRange != nil && it.RandRange.Set {
			if it.RandRange.From < 0 || it.RandRange.To > 255 {
				return nil, fmt.Errorf("noise[%d]: invalid randRange", i)
			}
			rMin, rMax = int(it.RandRange.From), int(it.RandRange.To)
		}
		var pkt []byte
		if hasPacket {
			var err error
			pkt, err = ParseByteSlice(it.Packet, it.Type)
			if err != nil {
				return nil, fmt.Errorf("noise[%d]: %w", i, err)
			}
		}
		items = append(items, noiseItem{
			randMin:      it.Rand.From,
			randMax:      it.Rand.To,
			randRangeMin: rMin,
			randRangeMax: rMax,
			packet:       pkt,
			delayMin:     it.Delay.From,
			delayMax:     it.Delay.To,
		})
	}
	return &noiseMask{
		resetMin: cfg.Reset.From,
		resetMax: cfg.Reset.To,
		items:    items,
	}, nil
}

func parseNoiseExp(exp string) ([]noiseSegment, error) {
	matches := noiseExpRe.FindAllStringSubmatchIndex(exp, -1)
	var out []noiseSegment
	last := 0
	for _, m := range matches {
		if strings.TrimSpace(exp[last:m[0]]) != "" {
			return nil, fmt.Errorf("invalid noise exp near %q", exp[last:m[0]])
		}
		last = m[1]
		key := exp[m[2]:m[3]]
		arg := ""
		if m[4] >= 0 {
			arg = exp[m[4]:m[5]]
		}
		seg, err := buildNoiseSegment(key, arg)
		if err != nil {
			return nil, err
		}
		out = append(out, seg)
	}
	if strings.TrimSpace(exp[last:]) != "" {
		return nil, fmt.Errorf("invalid noise exp near %q", exp[last:])
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty noise exp")
	}
	return out, nil
}

func buildNoiseSegment(key, arg string) (noiseSegment, error) {
	parseSize := func(kind noiseSegmentKind) (noiseSegment, error) {
		var r IntRange
		if err := r.parseString(arg); err != nil || !r.Set || r.From < 0 || r.To > 65535 {
			return noiseSegment{}, fmt.Errorf("invalid size %q for <%s>", arg, key)
		}
		return noiseSegment{kind: kind, minSize: r.From, maxSize: r.To}, nil
	}
	switch key {
	case "b":
		h := strings.TrimPrefix(strings.TrimPrefix(strings.Join(strings.Fields(arg), ""), "0x"), "0X")
		if len(h) == 0 {
			return noiseSegment{}, fmt.Errorf("empty bytes in <b>")
		}
		raw, err := hex.DecodeString(h)
		if err != nil {
			return noiseSegment{}, fmt.Errorf("invalid hex in <b>: %w", err)
		}
		return noiseSegment{kind: noiseSegBytes, bytes: raw}, nil
	case "r":
		return parseSize(noiseSegRandom)
	case "rc":
		return parseSize(noiseSegRandomASCII)
	case "rd":
		return parseSize(noiseSegRandomDigit)
	case "t":
		if arg != "" {
			return noiseSegment{}, fmt.Errorf("<t> takes no argument")
		}
		return noiseSegment{kind: noiseSegTimestamp}, nil
	case "c":
		if arg != "" {
			return noiseSegment{}, fmt.Errorf("<c> takes no argument")
		}
		return noiseSegment{kind: noiseSegCounter}, nil
	case "n":
		if arg != "" {
			return noiseSegment{}, fmt.Errorf("<n> takes no argument")
		}
		return noiseSegment{kind: noiseSegNonce}, nil
	default:
		return noiseSegment{}, fmt.Errorf("unknown <%s> in noise exp", key)
	}
}

func (m *noiseMask) OwnsSocket() bool { return false }

func (m *noiseMask) WrapPacketConn(_ context.Context, pc net.PacketConn, _ netip.AddrPort, _ C.Dialer, _ DialMeta) (net.PacketConn, error) {
	return &noisePacketConn{
		PacketConn: pc,
		mask:       m,
	}, nil
}

type noisePacketConn struct {
	net.PacketConn
	mask *noiseMask

	mu        sync.Mutex
	sentNoise bool
	lastWrite time.Time
	counter   atomic.Uint32
}

func (c *noisePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	now := time.Now()
	needNoise := !c.sentNoise
	if !needNoise && c.mask.resetMax > 0 && !c.lastWrite.IsZero() {
		resetAfter := time.Duration(randInt64Between(c.mask.resetMin, c.mask.resetMax)) * time.Second
		if resetAfter > 0 && now.Sub(c.lastWrite) >= resetAfter {
			needNoise = true
		}
	}
	c.lastWrite = now
	if needNoise {
		c.sentNoise = true
	}
	c.mu.Unlock()

	if needNoise {
		for _, item := range c.mask.items {
			pkt := c.renderItem(item)
			if len(pkt) > 0 {
				if _, err := c.PacketConn.WriteTo(pkt, addr); err != nil {
					return 0, err
				}
			}
			if item.delayMax > 0 {
				if d := randInt64Between(item.delayMin, item.delayMax); d > 0 {
					time.Sleep(time.Duration(d) * time.Millisecond)
				}
			}
		}
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *noisePacketConn) renderItem(it noiseItem) []byte {
	if len(it.segments) > 0 {
		var out []byte
		for _, seg := range it.segments {
			switch seg.kind {
			case noiseSegBytes:
				out = append(out, seg.bytes...)
			case noiseSegRandom:
				n := int(randInt64Between(seg.minSize, seg.maxSize))
				b := make([]byte, n)
				_, _ = cryptorand.Read(b)
				out = append(out, b...)
			case noiseSegRandomASCII:
				const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
				n := int(randInt64Between(seg.minSize, seg.maxSize))
				b := make([]byte, n)
				for i := range b {
					b[i] = chars[randv2.IntN(len(chars))]
				}
				out = append(out, b...)
			case noiseSegRandomDigit:
				n := int(randInt64Between(seg.minSize, seg.maxSize))
				b := make([]byte, n)
				for i := range b {
					b[i] = byte('0' + randv2.IntN(10))
				}
				out = append(out, b...)
			case noiseSegTimestamp:
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], uint32(time.Now().Unix()))
				out = append(out, b[:]...)
			case noiseSegCounter:
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], c.counter.Add(1))
				out = append(out, b[:]...)
			case noiseSegNonce:
				var b [8]byte
				_, _ = cryptorand.Read(b[:])
				out = append(out, b[:]...)
			}
		}
		return out
	}
	if len(it.packet) > 0 {
		return it.packet
	}
	n := int(randInt64Between(it.randMin, it.randMax))
	if n <= 0 {
		return nil
	}
	out := make([]byte, n)
	if it.randRangeMin == 0 && it.randRangeMax == 255 {
		_, _ = cryptorand.Read(out)
		return out
	}
	span := it.randRangeMax - it.randRangeMin + 1
	if span <= 0 {
		span = 1
	}
	for i := range out {
		out[i] = byte(it.randRangeMin + randv2.IntN(span))
	}
	return out
}
