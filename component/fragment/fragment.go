// Package fragment splits the first packets written to a TCP connection into
// small pieces, like the fragment feature of xray's freedom/finalmask outbound.
// It is mostly used to hide the SNI in the TLS ClientHello from DPI.
package fragment

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/sniffer"

	"github.com/metacubex/randv2"
)

const (
	DefaultPackets  = "tlshello"
	DefaultLength   = "100-200"
	DefaultInterval = "10-20"

	tlsRecordHeaderLen  = 5
	tlsRecordHandshake  = 22
	maxInterval         = 10 * 1000 // milliseconds
	maxFragmentedWrites = 1 << 16
)

// Range is an inclusive range of integers.
type Range struct {
	Min, Max int
}

func (r Range) rand() int {
	return randBetween(r.Min, r.Max)
}

// NewSNIConfig splits inside the first SNI label, either into TLS records
// or into separate stream writes.
func NewSNIConfig(record bool, delay time.Duration) *Config {
	return &Config{TLSHello: true, sni: true, record: record, delay: delay}
}

type Config struct {
	sni, record bool
	delay       time.Duration
	// TLSHello only fragments the first write when it is a TLS handshake record,
	// each fragment is sent as its own TLS record.
	TLSHello bool
	// AllWrites fragments every TCP write when both TLSHello is false and
	// PacketsFrom/PacketsTo are 0 (matching Xray FinalMask empty packets).
	AllWrites bool
	// PacketsFrom and PacketsTo are the range of writes (starting from 1) to fragment
	// when TLSHello and AllWrites are false.
	PacketsFrom, PacketsTo uint32
	// Lengths are the sizes in bytes of the fragments of one write: the first entry is
	// used by the first fragment, the second by the second one and so on, the last
	// entry is used by all the remaining fragments. Never empty.
	Lengths []Range
	// Intervals are the delays in milliseconds after each fragment, indexed like Lengths.
	// Never empty.
	Intervals []Range
	// MaxSplit limits how many fragments one write is split into, the last fragment
	// carries all the remaining data. Zero means no limit.
	MaxSplit Range
}

// Options are the user facing options, empty values mean the default.
type Options struct {
	Packets   string   `proxy:"packets,omitempty"`   // "tlshello" or a range of writes like "1-3"
	Length    string   `proxy:"length,omitempty"`    // size of every fragment like "100-200"
	Interval  string   `proxy:"interval,omitempty"`  // delay after every fragment like "10-20"
	Lengths   []string `proxy:"lengths,omitempty"`   // per fragment sizes, takes precedence over Length
	Intervals []string `proxy:"intervals,omitempty"` // per fragment delays, takes precedence over Interval
	MaxSplit  string   `proxy:"max-split,omitempty"` // max number of fragments like "3" or "2-4", "0" or empty for no limit
}

func parseRange(name, s string, min, max int) (r Range, err error) {
	a, b, isRange := strings.Cut(strings.TrimSpace(s), "-")
	r.Min, err = strconv.Atoi(strings.TrimSpace(a))
	if err != nil {
		return Range{}, fmt.Errorf("invalid fragment %s %q", name, s)
	}
	r.Max = r.Min
	if isRange {
		r.Max, err = strconv.Atoi(strings.TrimSpace(b))
		if err != nil {
			return Range{}, fmt.Errorf("invalid fragment %s %q", name, s)
		}
	}
	if r.Min > r.Max || r.Min < min || r.Max > max {
		return Range{}, fmt.Errorf("invalid fragment %s %q: must be in %d-%d", name, s, min, max)
	}
	return r, nil
}

func parseRanges(name string, list []string, fallback string, min, max int) ([]Range, error) {
	if len(list) == 0 {
		list = []string{fallback}
	}
	ranges := make([]Range, 0, len(list))
	for _, s := range list {
		r, err := parseRange(name, s, min, max)
		if err != nil {
			return nil, err
		}
		ranges = append(ranges, r)
	}
	return ranges, nil
}

// ParseConfig parses the user facing options (empty packets defaults to tlshello).
func ParseConfig(options Options) (*Config, error) {
	if options.Packets == "" {
		options.Packets = DefaultPackets
	}
	return parseConfig(options, false)
}

// ParseFinalMaskConfig parses Xray FinalMask fragment options where empty
// packets means fragment every write and default delay is 0.
func ParseFinalMaskConfig(options Options) (*Config, error) {
	if options.Interval == "" {
		options.Interval = "0"
	}
	return parseConfig(options, true)
}

func parseConfig(options Options, allowAllWrites bool) (*Config, error) {
	if options.Length == "" && len(options.Lengths) == 0 {
		options.Length = DefaultLength
	}
	if options.Interval == "" && len(options.Intervals) == 0 {
		options.Interval = DefaultInterval
	}
	if options.MaxSplit == "" {
		options.MaxSplit = "0"
	}

	config := &Config{}
	var err error
	trimmedPackets := strings.TrimSpace(options.Packets)
	switch {
	case trimmedPackets == "" && allowAllWrites:
		config.AllWrites = true
	case strings.EqualFold(trimmedPackets, "tlshello"):
		config.TLSHello = true
	default:
		var packets Range
		packets, err = parseRange("packets", trimmedPackets, 1, maxFragmentedWrites)
		if err != nil {
			return nil, err
		}
		config.PacketsFrom, config.PacketsTo = uint32(packets.Min), uint32(packets.Max)
	}
	config.Lengths, err = parseRanges("length", options.Lengths, options.Length, 0, 1<<14)
	if err != nil {
		return nil, err
	}
	if config.Lengths[len(config.Lengths)-1].Min == 0 {
		return nil, fmt.Errorf("last fragment length must be positive")
	}
	config.Intervals, err = parseRanges("interval", options.Intervals, options.Interval, 0, maxInterval)
	if err != nil {
		return nil, err
	}
	config.MaxSplit, err = parseRange("max-split", options.MaxSplit, 0, 1<<14)
	if err != nil {
		return nil, err
	}
	if config.MaxSplit.Min == 0 && config.MaxSplit.Max != 0 {
		return nil, fmt.Errorf("invalid fragment max-split %q: a range can't start from 0", options.MaxSplit)
	}
	return config, nil
}

// at returns the range used by the fragment number index (starting from 0).
func at(ranges []Range, index int) Range {
	if index >= len(ranges) {
		index = len(ranges) - 1
	}
	return ranges[index]
}

func randBetween(min, max int) int {
	if max <= min {
		return min
	}
	return min + randv2.IntN(max-min+1)
}

type Conn struct {
	tcp *net.TCPConn
	N.ExtendedConn
	config *Config

	access sync.Mutex
	count  uint32
	done   atomic.Bool
}

// NewConn returns a conn fragmenting the first writes of c following config.
func NewConn(c net.Conn, config *Config) *Conn {
	tcp, _ := c.(*net.TCPConn)
	return &Conn{tcp: tcp, ExtendedConn: N.NewExtendedConn(c), config: config}
}

func (c *Conn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if c.done.Load() {
		return c.ExtendedConn.Write(b)
	}
	c.access.Lock()
	defer c.access.Unlock()
	if c.done.Load() {
		return c.ExtendedConn.Write(b)
	}
	c.count++

	if c.config.TLSHello {
		defer c.done.Store(true)
		if len(b) <= tlsRecordHeaderLen || b[0] != tlsRecordHandshake || b[1] != 3 || b[5] != 1 {
			return c.ExtendedConn.Write(b)
		}
		recordLen := tlsRecordHeaderLen + int(binary.BigEndian.Uint16(b[3:5]))
		if recordLen <= 5 || recordLen > 5+16384 || len(b) < recordLen {
			return c.ExtendedConn.Write(b)
		}
		cfg := c.config
		if cfg.sni {
			name, offset := sniffer.ClientHelloServerName(b[5:recordLen])
			label, _, _ := strings.Cut(name, ".")
			if len(label) == 0 {
				return c.ExtendedConn.Write(b)
			}
			last := len(label) - 1
			if last == 0 {
				last = 1
			}
			split := offset + randBetween(1, last)
			if split >= recordLen-5 {
				return c.ExtendedConn.Write(b)
			}
			if !cfg.record {
				n, err := c.writePart(b[:5+split])
				if err != nil {
					return n, err
				}
				waitSegment(c.tcp, cfg.delay)
				m, err := c.writePart(b[n:])
				return n + m, err
			}
			cfg = &Config{Lengths: []Range{{split, split}}, Intervals: []Range{{}}, MaxSplit: Range{2, 2}}
		}
		n, err := c.splitWrite(b[5:recordLen], b[:3], cfg)
		if err != nil {
			if n == 0 {
				return 0, err
			}
			return n + 5, err
		}
		if recordLen < len(b) {
			m, err := c.writePart(b[recordLen:])
			return recordLen + m, err
		}
		return len(b), nil
	}
	if !c.config.AllWrites {
		if c.count >= c.config.PacketsTo {
			defer c.done.Store(true)
		}
		if c.count < c.config.PacketsFrom {
			return c.ExtendedConn.Write(b)
		}
	}
	return c.splitWrite(b, nil, c.config)
}

func (c *Conn) writePart(p []byte) (int, error) {
	n, err := c.ExtendedConn.Write(p)
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	return n, err
}

// With a TLS header, coalesce consecutive zero-delay records. Raw TCP
// fragments always use separate writes even when the delay is zero.
func (c *Conn) splitWrite(data, header []byte, cfg *Config) (int, error) {
	limit := cfg.MaxSplit.rand()
	var pending []byte
	sent, parts, queued := 0, 0, 0
	for i := 0; len(data) > 0; i++ {
		size := at(cfg.Lengths, i).rand()
		if size > len(data) || (limit > 0 && parts+1 >= limit) {
			size = len(data)
		}
		delay := at(cfg.Intervals, i).rand()
		if size > 0 {
			parts++
			if header == nil {
				n, err := c.writePart(data[:size])
				sent += n
				if err != nil {
					return sent, err
				}
			} else {
				queued += size
				pending = append(pending, header...)
				pending = binary.BigEndian.AppendUint16(pending, uint16(size))
				pending = append(pending, data[:size]...)
			}
			data = data[size:]
		}
		if delay > 0 || len(data) == 0 {
			if len(pending) > 0 {
				if _, err := c.writePart(pending); err != nil {
					return sent, err
				}
				sent += queued
				pending = nil
				queued = 0
			}
			if len(data) > 0 {
				time.Sleep(time.Duration(delay) * time.Millisecond)
			}
		}
	}
	return sent, nil
}

func (c *Conn) WriteBuffer(buffer *buf.Buffer) error {
	if c.done.Load() {
		return c.ExtendedConn.WriteBuffer(buffer)
	}
	defer buffer.Release()
	_, err := c.Write(buffer.Bytes())
	return err
}

func (c *Conn) Upstream() any {
	return c.ExtendedConn
}

func (c *Conn) ReaderReplaceable() bool {
	return true
}

func (c *Conn) WriterReplaceable() bool {
	return c.done.Load()
}
