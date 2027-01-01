package finalmask

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/metacubex/randv2"
)

// IntRange parses either a single integer (number or string) or an inclusive
// "min-max" range string, matching Xray's Int32Range JSON representation.
type IntRange struct {
	From int64
	To   int64
	Set  bool
}

func (r *IntRange) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		return nil
	}
	r.Set = true
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		return r.parseString(str)
	}
	var n int64
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	r.From, r.To = n, n
	return nil
}

func (r *IntRange) parseString(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		r.Set = false
		return nil
	}
	a, b, isRange := strings.Cut(s, "-")
	from, err := strconv.ParseInt(strings.TrimSpace(a), 10, 64)
	if err != nil {
		return fmt.Errorf("invalid range %q", s)
	}
	to := from
	if isRange {
		to, err = strconv.ParseInt(strings.TrimSpace(b), 10, 64)
		if err != nil {
			return fmt.Errorf("invalid range %q", s)
		}
	}
	if from > to {
		from, to = to, from
	}
	r.From, r.To, r.Set = from, to, true
	return nil
}

func (r IntRange) Rand() int64 {
	return randInt64Between(r.From, r.To)
}

func (r IntRange) String() string {
	if !r.Set {
		return ""
	}
	if r.From == r.To {
		return strconv.FormatInt(r.From, 10)
	}
	return fmt.Sprintf("%d-%d", r.From, r.To)
}

func randInt64Between(minVal, maxVal int64) int64 {
	if maxVal <= minVal {
		return minVal
	}
	return minVal + randv2.Int64N(maxVal-minVal+1)
}

// ParseByteSlice decodes polymorphic Xray packet/bytes payloads supporting
// array ([]byte / []int), str, hex, and base64 encodings.
func ParseByteSlice(data json.RawMessage, typ string) ([]byte, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "", "array":
		var ints []int
		if err := json.Unmarshal(data, &ints); err == nil {
			out := make([]byte, len(ints))
			for i, v := range ints {
				if v < 0 || v > 255 {
					return nil, fmt.Errorf("array element %d out of byte range: %d", i, v)
				}
				out[i] = byte(v)
			}
			return out, nil
		}
		// Fallback for string mistakenly given with empty/array type.
		var str string
		if err := json.Unmarshal(data, &str); err == nil {
			return []byte(str), nil
		}
		return nil, fmt.Errorf("invalid array byte slice")
	case "str":
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return nil, fmt.Errorf("type=str requires string: %w", err)
		}
		return []byte(str), nil
	case "hex":
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return nil, fmt.Errorf("type=hex requires string: %w", err)
		}
		return hex.DecodeString(strings.TrimSpace(str))
	case "base64":
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return nil, fmt.Errorf("type=base64 requires string: %w", err)
		}
		return base64.StdEncoding.DecodeString(strings.TrimSpace(str))
	default:
		return nil, fmt.Errorf("unknown byte encoding type %q", typ)
	}
}

// ParsePorts parses a port list such as "443,1000-1005" or JSON number/string/array.
func ParsePorts(raw json.RawMessage) ([]uint16, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return nil, err
		}
		var out []uint16
		for _, item := range items {
			ps, err := ParsePorts(item)
			if err != nil {
				return nil, err
			}
			out = append(out, ps...)
		}
		return out, nil
	}
	if trimmed[0] != '"' {
		var p uint16
		if err := json.Unmarshal(raw, &p); err != nil || p == 0 {
			return nil, fmt.Errorf("invalid port %s", trimmed)
		}
		return []uint16{p}, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	var out []uint16
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		a, b, isRange := strings.Cut(part, "-")
		from, err := strconv.ParseUint(strings.TrimSpace(a), 10, 16)
		if err != nil || from == 0 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		to := from
		if isRange {
			to, err = strconv.ParseUint(strings.TrimSpace(b), 10, 16)
			if err != nil || to == 0 || to < from {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
		}
		for p := from; p <= to; p++ {
			out = append(out, uint16(p))
		}
	}
	return out, nil
}
