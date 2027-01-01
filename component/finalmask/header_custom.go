package finalmask

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/randv2"
)

func init() {
	RegisterTCP("header-custom", buildHeaderCustomTCP, true)
	RegisterUDP("header-custom", buildHeaderCustomUDP, true)
}

var customVarPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type customTransformJSON struct {
	Op   string                   `json:"op"`
	Args []customTransformArgJSON `json:"args"`
}

type customTransformArgJSON struct {
	Type      string               `json:"type"`
	Bytes     json.RawMessage      `json:"bytes"`
	U64       *uint64              `json:"u64"`
	Reuse     string               `json:"reuse"`
	Metadata  string               `json:"metadata"`
	Transform *customTransformJSON `json:"transform"`
}

type customItemJSON struct {
	Delay     IntRange             `json:"delay"`
	Rand      int                  `json:"rand"`
	RandRange *IntRange            `json:"randRange"`
	Capture   string               `json:"capture"`
	Type      string               `json:"type"`
	Reuse     string               `json:"reuse"`
	Transform *customTransformJSON `json:"transform"`
	Packet    json.RawMessage      `json:"packet"`
}

type customItem struct {
	delayMin  int64
	delayMax  int64
	randLen   int
	randMin   int
	randMax   int
	packet    []byte
	capture   string
	reuse     string
	transform *customExpr
}

type customExpr struct {
	op   string
	args []customExprArg
}

type customExprArg struct {
	hasBytes bool
	bytes    []byte
	hasU64   bool
	u64      uint64
	reuse    string
	metadata string
	expr     *customExpr
}

func parseCustomItem(raw customItemJSON) (customItem, error) {
	if raw.Capture != "" && !customVarPattern.MatchString(raw.Capture) {
		return customItem{}, fmt.Errorf("invalid capture variable %q", raw.Capture)
	}
	if raw.Reuse != "" && !customVarPattern.MatchString(raw.Reuse) {
		return customItem{}, fmt.Errorf("invalid reuse variable %q", raw.Reuse)
	}
	if raw.Delay.From < 0 || raw.Delay.To > 10000 {
		return customItem{}, fmt.Errorf("delay out of range")
	}
	if raw.Rand < 0 || raw.Rand > 65536 {
		return customItem{}, fmt.Errorf("rand out of range")
	}

	packetTrimmed := strings.TrimSpace(string(raw.Packet))
	hasPacket := packetTrimmed != "" && packetTrimmed != "null"
	kindCount := 0
	if hasPacket {
		kindCount++
	}
	if raw.Rand > 0 {
		kindCount++
	}
	if raw.Reuse != "" {
		kindCount++
	}
	if raw.Transform != nil {
		kindCount++
	}
	if kindCount > 1 || (kindCount == 0 && raw.Capture != "") {
		return customItem{}, fmt.Errorf("exactly one item kind (packet, rand, reuse, transform) must be set")
	}

	item := customItem{
		delayMin: raw.Delay.From,
		delayMax: raw.Delay.To,
		randLen:  raw.Rand,
		randMin:  0,
		randMax:  255,
		capture:  raw.Capture,
		reuse:    raw.Reuse,
	}
	if raw.RandRange != nil && raw.RandRange.Set {
		if raw.RandRange.From < 0 || raw.RandRange.To > 255 {
			return customItem{}, fmt.Errorf("invalid randRange")
		}
		item.randMin = int(raw.RandRange.From)
		item.randMax = int(raw.RandRange.To)
	}
	if hasPacket {
		data, err := ParseByteSlice(raw.Packet, raw.Type)
		if err != nil {
			return customItem{}, err
		}
		item.packet = data
	}
	if raw.Transform != nil {
		expr, err := parseCustomExpr(raw.Transform)
		if err != nil {
			return customItem{}, err
		}
		item.transform = expr
	}
	return item, nil
}

func parseCustomExpr(raw *customTransformJSON) (*customExpr, error) {
	if raw == nil {
		return nil, nil
	}
	if raw.Op == "" {
		return nil, fmt.Errorf("transform op is required")
	}
	if len(raw.Args) == 0 {
		return nil, fmt.Errorf("transform args are required")
	}
	args := make([]customExprArg, 0, len(raw.Args))
	for _, a := range raw.Args {
		pa, err := parseCustomExprArg(a)
		if err != nil {
			return nil, err
		}
		args = append(args, pa)
	}
	return &customExpr{op: raw.Op, args: args}, nil
}

func parseCustomExprArg(raw customTransformArgJSON) (customExprArg, error) {
	trimmedBytes := strings.TrimSpace(string(raw.Bytes))
	hasBytes := trimmedBytes != "" && trimmedBytes != "null"
	kindCount := 0
	if hasBytes {
		kindCount++
	}
	if raw.U64 != nil {
		kindCount++
	}
	if raw.Reuse != "" {
		kindCount++
	}
	if raw.Metadata != "" {
		kindCount++
	}
	if raw.Transform != nil {
		kindCount++
	}
	if kindCount != 1 {
		return customExprArg{}, fmt.Errorf("transform arg must set exactly one value")
	}
	if hasBytes {
		b, err := ParseByteSlice(raw.Bytes, raw.Type)
		if err != nil {
			return customExprArg{}, err
		}
		return customExprArg{hasBytes: true, bytes: b}, nil
	}
	if raw.U64 != nil {
		return customExprArg{hasU64: true, u64: *raw.U64}, nil
	}
	if raw.Reuse != "" {
		if !customVarPattern.MatchString(raw.Reuse) {
			return customExprArg{}, fmt.Errorf("invalid reuse variable %q", raw.Reuse)
		}
		return customExprArg{reuse: raw.Reuse}, nil
	}
	if raw.Metadata != "" {
		return customExprArg{metadata: raw.Metadata}, nil
	}
	expr, err := parseCustomExpr(raw.Transform)
	if err != nil {
		return customExprArg{}, err
	}
	return customExprArg{expr: expr}, nil
}

type customEvalCtx struct {
	vars   map[string][]byte
	local  netip.AddrPort
	remote netip.AddrPort
}

func newCustomEvalCtx(local, remote net.Addr) *customEvalCtx {
	return &customEvalCtx{
		vars:   make(map[string][]byte),
		local:  addrToAddrPort(local),
		remote: addrToAddrPort(remote),
	}
}

type evalVal struct {
	isU64 bool
	u64   uint64
	bytes []byte
}

func (v evalVal) asBytes() ([]byte, error) {
	if v.isU64 {
		return nil, fmt.Errorf("expected bytes, got uint64")
	}
	return v.bytes, nil
}

func (v evalVal) asU64() (uint64, error) {
	if v.isU64 {
		return v.u64, nil
	}
	switch len(v.bytes) {
	case 1:
		return uint64(v.bytes[0]), nil
	case 2:
		return uint64(binary.BigEndian.Uint16(v.bytes)), nil
	case 4:
		return uint64(binary.BigEndian.Uint32(v.bytes)), nil
	case 8:
		return binary.BigEndian.Uint64(v.bytes), nil
	default:
		return 0, fmt.Errorf("cannot convert %d-byte slice to uint64", len(v.bytes))
	}
}

func (e *customExpr) eval(ctx *customEvalCtx) (evalVal, error) {
	evalArg := func(a customExprArg) (evalVal, error) {
		switch {
		case a.hasBytes:
			return evalVal{bytes: a.bytes}, nil
		case a.hasU64:
			return evalVal{isU64: true, u64: a.u64}, nil
		case a.reuse != "":
			v, ok := ctx.vars[a.reuse]
			if !ok {
				return evalVal{}, fmt.Errorf("undefined variable %q", a.reuse)
			}
			return evalVal{bytes: v}, nil
		case a.metadata != "":
			return evalMetadata(a.metadata, ctx)
		case a.expr != nil:
			return a.expr.eval(ctx)
		default:
			return evalVal{}, fmt.Errorf("empty transform arg")
		}
	}

	switch e.op {
	case "concat":
		var out []byte
		for _, a := range e.args {
			v, err := evalArg(a)
			if err != nil {
				return evalVal{}, err
			}
			b, err := v.asBytes()
			if err != nil {
				return evalVal{}, err
			}
			out = append(out, b...)
		}
		return evalVal{bytes: out}, nil
	case "slice":
		if len(e.args) != 3 {
			return evalVal{}, fmt.Errorf("slice requires 3 args")
		}
		srcV, err := evalArg(e.args[0])
		if err != nil {
			return evalVal{}, err
		}
		src, err := srcV.asBytes()
		if err != nil {
			return evalVal{}, err
		}
		offV, err := evalArg(e.args[1])
		if err != nil {
			return evalVal{}, err
		}
		off, err := offV.asU64()
		if err != nil {
			return evalVal{}, err
		}
		lenV, err := evalArg(e.args[2])
		if err != nil {
			return evalVal{}, err
		}
		length, err := lenV.asU64()
		if err != nil {
			return evalVal{}, err
		}
		if off+length > uint64(len(src)) {
			return evalVal{}, fmt.Errorf("slice out of bounds")
		}
		return evalVal{bytes: append([]byte(nil), src[off:off+length]...)}, nil
	case "be16", "be32", "le16", "le32", "le64":
		if len(e.args) != 1 {
			return evalVal{}, fmt.Errorf("%s requires 1 arg", e.op)
		}
		v, err := evalArg(e.args[0])
		if err != nil {
			return evalVal{}, err
		}
		n, err := v.asU64()
		if err != nil {
			return evalVal{}, err
		}
		switch e.op {
		case "be16":
			b := make([]byte, 2)
			binary.BigEndian.PutUint16(b, uint16(n))
			return evalVal{bytes: b}, nil
		case "be32":
			b := make([]byte, 4)
			binary.BigEndian.PutUint32(b, uint32(n))
			return evalVal{bytes: b}, nil
		case "le16":
			b := make([]byte, 2)
			binary.LittleEndian.PutUint16(b, uint16(n))
			return evalVal{bytes: b}, nil
		case "le32":
			b := make([]byte, 4)
			binary.LittleEndian.PutUint32(b, uint32(n))
			return evalVal{bytes: b}, nil
		default:
			b := make([]byte, 8)
			binary.LittleEndian.PutUint64(b, n)
			return evalVal{bytes: b}, nil
		}
	case "xor16", "xor32":
		if len(e.args) != 2 {
			return evalVal{}, fmt.Errorf("%s requires 2 args", e.op)
		}
		aV, err := evalArg(e.args[0])
		if err != nil {
			return evalVal{}, err
		}
		bV, err := evalArg(e.args[1])
		if err != nil {
			return evalVal{}, err
		}
		a, err := aV.asU64()
		if err != nil {
			return evalVal{}, err
		}
		b, err := bV.asU64()
		if err != nil {
			return evalVal{}, err
		}
		if e.op == "xor16" {
			return evalVal{isU64: true, u64: (a ^ b) & 0xFFFF}, nil
		}
		return evalVal{isU64: true, u64: (a ^ b) & 0xFFFFFFFF}, nil
	case "pad":
		if len(e.args) != 2 && len(e.args) != 3 {
			return evalVal{}, fmt.Errorf("pad requires 2 or 3 args")
		}
		srcV, err := evalArg(e.args[0])
		if err != nil {
			return evalVal{}, err
		}
		src, err := srcV.asBytes()
		if err != nil {
			return evalVal{}, err
		}
		sizeV, err := evalArg(e.args[1])
		if err != nil {
			return evalVal{}, err
		}
		size, err := sizeV.asU64()
		if err != nil {
			return evalVal{}, err
		}
		var fill byte
		if len(e.args) == 3 {
			fV, err := evalArg(e.args[2])
			if err != nil {
				return evalVal{}, err
			}
			f, err := fV.asU64()
			if err != nil {
				return evalVal{}, err
			}
			fill = byte(f)
		}
		if uint64(len(src)) >= size {
			return evalVal{bytes: append([]byte(nil), src...)}, nil
		}
		out := make([]byte, size)
		copy(out, src)
		for i := len(src); i < int(size); i++ {
			out[i] = fill
		}
		return evalVal{bytes: out}, nil
	case "truncate":
		if len(e.args) != 2 {
			return evalVal{}, fmt.Errorf("truncate requires 2 args")
		}
		srcV, err := evalArg(e.args[0])
		if err != nil {
			return evalVal{}, err
		}
		src, err := srcV.asBytes()
		if err != nil {
			return evalVal{}, err
		}
		sizeV, err := evalArg(e.args[1])
		if err != nil {
			return evalVal{}, err
		}
		size, err := sizeV.asU64()
		if err != nil {
			return evalVal{}, err
		}
		if uint64(len(src)) <= size {
			return evalVal{bytes: append([]byte(nil), src...)}, nil
		}
		return evalVal{bytes: append([]byte(nil), src[:size]...)}, nil
	case "add", "sub", "and", "or", "shl", "shr":
		if len(e.args) != 2 {
			return evalVal{}, fmt.Errorf("%s requires 2 args", e.op)
		}
		aV, err := evalArg(e.args[0])
		if err != nil {
			return evalVal{}, err
		}
		bV, err := evalArg(e.args[1])
		if err != nil {
			return evalVal{}, err
		}
		a, err := aV.asU64()
		if err != nil {
			return evalVal{}, err
		}
		b, err := bV.asU64()
		if err != nil {
			return evalVal{}, err
		}
		switch e.op {
		case "add":
			return evalVal{isU64: true, u64: a + b}, nil
		case "sub":
			return evalVal{isU64: true, u64: a - b}, nil
		case "and":
			return evalVal{isU64: true, u64: a & b}, nil
		case "or":
			return evalVal{isU64: true, u64: a | b}, nil
		case "shl":
			return evalVal{isU64: true, u64: a << (b & 63)}, nil
		default:
			return evalVal{isU64: true, u64: a >> (b & 63)}, nil
		}
	default:
		return evalVal{}, fmt.Errorf("unsupported transform op %q", e.op)
	}
}

func (e *customExpr) measure(sizes map[string]int) (int, error) {
	switch e.op {
	case "concat":
		total := 0
		for _, a := range e.args {
			n, err := a.measure(sizes)
			if err != nil {
				return 0, err
			}
			total += n
		}
		return total, nil
	case "slice":
		if len(e.args) == 3 && e.args[2].hasU64 {
			return int(e.args[2].u64), nil
		}
		return 0, fmt.Errorf("cannot determine slice length statically")
	case "be16", "le16":
		return 2, nil
	case "be32", "le32":
		return 4, nil
	case "le64":
		return 8, nil
	case "pad", "truncate":
		if len(e.args) >= 2 && e.args[1].hasU64 {
			return int(e.args[1].u64), nil
		}
		return 0, fmt.Errorf("cannot determine %s length statically", e.op)
	default:
		return 0, fmt.Errorf("unsupported byte length for op %q", e.op)
	}
}

func (a customExprArg) measure(sizes map[string]int) (int, error) {
	switch {
	case a.hasBytes:
		return len(a.bytes), nil
	case a.reuse != "":
		n, ok := sizes[a.reuse]
		if !ok {
			return 0, fmt.Errorf("unknown size for variable %q", a.reuse)
		}
		return n, nil
	case a.expr != nil:
		return a.expr.measure(sizes)
	default:
		return 0, fmt.Errorf("transform arg does not have fixed byte length")
	}
}

func evalMetadata(name string, ctx *customEvalCtx) (evalVal, error) {
	switch strings.ToLower(name) {
	case "local_port":
		if ctx.local.IsValid() {
			return evalVal{isU64: true, u64: uint64(ctx.local.Port())}, nil
		}
		return evalVal{isU64: true, u64: 0}, nil
	case "remote_port":
		if ctx.remote.IsValid() {
			return evalVal{isU64: true, u64: uint64(ctx.remote.Port())}, nil
		}
		return evalVal{isU64: true, u64: 0}, nil
	case "unix_time", "timestamp":
		return evalVal{isU64: true, u64: uint64(time.Now().Unix())}, nil
	default:
		return evalVal{}, fmt.Errorf("unsupported metadata %q", name)
	}
}

func (it customItem) eval(ctx *customEvalCtx) ([]byte, error) {
	var out []byte
	switch {
	case it.randLen > 0:
		out = make([]byte, it.randLen)
		if it.randMin == 0 && it.randMax == 255 {
			if _, err := cryptorand.Read(out); err != nil {
				return nil, err
			}
		} else {
			span := it.randMax - it.randMin + 1
			if span <= 0 {
				span = 1
			}
			for i := range out {
				out[i] = byte(it.randMin + randv2.IntN(span))
			}
		}
	case len(it.packet) > 0:
		out = it.packet
	case it.reuse != "":
		v, ok := ctx.vars[it.reuse]
		if !ok {
			return nil, fmt.Errorf("undefined variable %q", it.reuse)
		}
		out = v
	case it.transform != nil:
		v, err := it.transform.eval(ctx)
		if err != nil {
			return nil, err
		}
		b, err := v.asBytes()
		if err != nil {
			return nil, err
		}
		out = b
	}
	if it.capture != "" {
		ctx.vars[it.capture] = append([]byte(nil), out...)
	}
	return out, nil
}

func (it customItem) measure(sizes map[string]int) (int, error) {
	var n int
	var err error
	switch {
	case it.randLen > 0:
		n = it.randLen
	case len(it.packet) > 0:
		n = len(it.packet)
	case it.reuse != "":
		var ok bool
		n, ok = sizes[it.reuse]
		if !ok {
			return 0, fmt.Errorf("unknown size for variable %q", it.reuse)
		}
	case it.transform != nil:
		n, err = it.transform.measure(sizes)
		if err != nil {
			return 0, err
		}
	}
	if it.capture != "" {
		sizes[it.capture] = n
	}
	return n, nil
}

// --- TCP header-custom ---

type headerCustomTCPMask struct {
	clients [][]customItem
	servers [][]customItem
}

func buildHeaderCustomTCP(raw json.RawMessage) (TCPMask, error) {
	var cfg struct {
		Clients [][]customItemJSON `json:"clients"`
		Servers [][]customItemJSON `json:"servers"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	parseSide := func(side string, rounds [][]customItemJSON) ([][]customItem, error) {
		out := make([][]customItem, len(rounds))
		for i, round := range rounds {
			out[i] = make([]customItem, 0, len(round))
			for j, rawItem := range round {
				item, err := parseCustomItem(rawItem)
				if err != nil {
					return nil, fmt.Errorf("%s[%d][%d]: %w", side, i, j, err)
				}
				out[i] = append(out[i], item)
			}
		}
		return out, nil
	}
	clients, err := parseSide("clients", cfg.Clients)
	if err != nil {
		return nil, err
	}
	servers, err := parseSide("servers", cfg.Servers)
	if err != nil {
		return nil, err
	}
	if len(clients) == 0 && len(servers) == 0 {
		return nil, fmt.Errorf("header-custom requires at least one client or server round")
	}
	return &headerCustomTCPMask{clients: clients, servers: servers}, nil
}

func (m *headerCustomTCPMask) WrapConn(_ context.Context, conn net.Conn, _ string, _ C.Dialer, _ DialMeta) (net.Conn, error) {
	return &headerCustomTCPConn{
		ExtendedConn: N.NewExtendedConn(conn),
		mask:         m,
	}, nil
}

type headerCustomTCPConn struct {
	N.ExtendedConn
	mask *headerCustomTCPMask

	once sync.Once
	done atomic.Bool
	err  error
}

func (c *headerCustomTCPConn) handshake() {
	evalCtx := newCustomEvalCtx(c.LocalAddr(), c.RemoteAddr())
	sizes := make(map[string]int)

	writeRound := func(seq []customItem) error {
		var merged []byte
		for _, item := range seq {
			if item.delayMax > 0 {
				if len(merged) > 0 {
					if _, err := c.ExtendedConn.Write(merged); err != nil {
						return err
					}
					merged = nil
				}
				d := randInt64Between(item.delayMin, item.delayMax)
				if d > 0 {
					time.Sleep(time.Duration(d) * time.Millisecond)
				}
			}
			part, err := item.eval(evalCtx)
			if err != nil {
				return err
			}
			if item.capture != "" {
				sizes[item.capture] = len(part)
			}
			merged = append(merged, part...)
		}
		if len(merged) > 0 {
			n, err := c.ExtendedConn.Write(merged)
			if err != nil {
				return err
			}
			if n != len(merged) {
				return io.ErrShortWrite
			}
		}
		return nil
	}

	readRound := func(seq []customItem) error {
		for _, item := range seq {
			length, err := item.measure(sizes)
			if err != nil {
				return err
			}
			if length == 0 {
				continue
			}
			buf := make([]byte, length)
			if _, err := io.ReadFull(c.ExtendedConn, buf); err != nil {
				return err
			}
			switch {
			case item.randLen > 0:
			case len(item.packet) > 0:
				if !bytes.Equal(item.packet, buf) {
					return fmt.Errorf("header-custom: server header mismatch")
				}
			case item.reuse != "":
				saved, ok := evalCtx.vars[item.reuse]
				if !ok || !bytes.Equal(saved, buf) {
					return fmt.Errorf("header-custom: server reuse mismatch")
				}
			case item.transform != nil:
				v, err := item.transform.eval(evalCtx)
				if err != nil {
					return err
				}
				expected, err := v.asBytes()
				if err != nil || !bytes.Equal(expected, buf) {
					return fmt.Errorf("header-custom: server transform mismatch")
				}
			}
			if item.capture != "" {
				evalCtx.vars[item.capture] = append([]byte(nil), buf...)
				sizes[item.capture] = len(buf)
			}
		}
		return nil
	}

	j := 0
	for i := range c.mask.clients {
		if err := writeRound(c.mask.clients[i]); err != nil {
			c.err = err
			return
		}
		if j < len(c.mask.servers) {
			if err := readRound(c.mask.servers[j]); err != nil {
				c.err = err
				return
			}
			j++
		}
	}
	for j < len(c.mask.servers) {
		if err := readRound(c.mask.servers[j]); err != nil {
			c.err = err
			return
		}
		j++
	}
	c.done.Store(true)
}

func (c *headerCustomTCPConn) ensureHandshake() error {
	if c.done.Load() {
		return nil
	}
	c.once.Do(c.handshake)
	return c.err
}

func (c *headerCustomTCPConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.ensureHandshake(); err != nil {
		return 0, err
	}
	return c.ExtendedConn.Write(p)
}

func (c *headerCustomTCPConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.ensureHandshake(); err != nil {
		return 0, err
	}
	return c.ExtendedConn.Read(p)
}

func (c *headerCustomTCPConn) Upstream() any           { return c.ExtendedConn }
func (c *headerCustomTCPConn) ReaderReplaceable() bool { return c.done.Load() }
func (c *headerCustomTCPConn) WriterReplaceable() bool { return c.done.Load() }

// --- UDP header-custom ---

type headerCustomUDPMask struct {
	client     []customItem
	server     []customItem
	clientSize int
	serverSize int
}

func buildHeaderCustomUDP(raw json.RawMessage) (UDPMask, error) {
	var cfg struct {
		Client []customItemJSON `json:"client"`
		Server []customItemJSON `json:"server"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	parseList := func(side string, items []customItemJSON) ([]customItem, error) {
		out := make([]customItem, 0, len(items))
		for i, rawItem := range items {
			item, err := parseCustomItem(rawItem)
			if err != nil {
				return nil, fmt.Errorf("%s[%d]: %w", side, i, err)
			}
			out = append(out, item)
		}
		return out, nil
	}
	client, err := parseList("client", cfg.Client)
	if err != nil {
		return nil, err
	}
	server, err := parseList("server", cfg.Server)
	if err != nil {
		return nil, err
	}
	if len(client) == 0 && len(server) == 0 {
		return nil, fmt.Errorf("header-custom UDP requires client or server items")
	}

	sizes := make(map[string]int)
	clientSize := 0
	for _, it := range client {
		n, err := it.measure(sizes)
		if err != nil {
			return nil, fmt.Errorf("client header length: %w", err)
		}
		clientSize += n
	}
	serverSize := 0
	for _, it := range server {
		n, err := it.measure(sizes)
		if err != nil {
			return nil, fmt.Errorf("server header length: %w", err)
		}
		serverSize += n
	}
	return &headerCustomUDPMask{
		client:     client,
		server:     server,
		clientSize: clientSize,
		serverSize: serverSize,
	}, nil
}

func (m *headerCustomUDPMask) OwnsSocket() bool { return false }

func (m *headerCustomUDPMask) WrapPacketConn(_ context.Context, pc net.PacketConn, _ netip.AddrPort, _ C.Dialer, _ DialMeta) (net.PacketConn, error) {
	return &headerCustomUDPPacketConn{
		PacketConn: pc,
		mask:       m,
	}, nil
}

type headerCustomUDPPacketConn struct {
	net.PacketConn
	mask *headerCustomUDPMask
}

func (c *headerCustomUDPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	evalCtx := newCustomEvalCtx(c.LocalAddr(), addr)
	out := make([]byte, 0, c.mask.clientSize+len(p))
	for _, item := range c.mask.client {
		part, err := item.eval(evalCtx)
		if err != nil {
			return 0, err
		}
		out = append(out, part...)
	}
	out = append(out, p...)
	n, err := c.PacketConn.WriteTo(out, addr)
	if err != nil {
		return 0, err
	}
	if n < len(out) {
		if n <= c.mask.clientSize {
			return 0, nil
		}
		return n - c.mask.clientSize, nil
	}
	return len(p), nil
}

func (c *headerCustomUDPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, len(p)+c.mask.serverSize)
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if n < c.mask.serverSize {
			continue
		}
		if !c.matchServer(buf[:c.mask.serverSize], addr) {
			continue
		}
		payloadLen := copy(p, buf[c.mask.serverSize:n])
		return payloadLen, addr, nil
	}
}

func (c *headerCustomUDPPacketConn) matchServer(hdr []byte, addr net.Addr) bool {
	evalCtx := newCustomEvalCtx(c.LocalAddr(), addr)
	sizes := make(map[string]int)
	off := 0
	for _, item := range c.mask.server {
		n, err := item.measure(sizes)
		if err != nil || off+n > len(hdr) {
			return false
		}
		seg := hdr[off : off+n]
		off += n
		switch {
		case item.randLen > 0:
		case len(item.packet) > 0:
			if !bytes.Equal(item.packet, seg) {
				return false
			}
		case item.reuse != "":
			saved, ok := evalCtx.vars[item.reuse]
			if !ok || !bytes.Equal(saved, seg) {
				return false
			}
		case item.transform != nil:
			v, err := item.transform.eval(evalCtx)
			if err != nil {
				return false
			}
			expected, err := v.asBytes()
			if err != nil || !bytes.Equal(expected, seg) {
				return false
			}
		}
		if item.capture != "" {
			evalCtx.vars[item.capture] = append([]byte(nil), seg...)
			sizes[item.capture] = n
		}
	}
	return true
}
