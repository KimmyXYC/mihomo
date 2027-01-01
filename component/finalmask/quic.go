package finalmask

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/tuic/common"
	"github.com/metacubex/quic-go"
	cc "github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/sing-quic/hysteria2/congestion"
)

// QuicParams stores parsed QUIC transport overrides compatible with Xray's
// finalmask.quicParams configuration.
type QuicParams struct {
	Congestion                    string
	BbrProfile                    string
	BrutalUp                      uint64
	BrutalDown                    uint64
	Debug                         bool
	BrutalDisableLossCompensation bool
	InitStreamReceiveWindow       uint64
	MaxStreamReceiveWindow        uint64
	InitConnReceiveWindow         uint64
	MaxConnReceiveWindow          uint64
	MaxIdleTimeout                int64
	KeepAlivePeriod               int64
	MaxIncomingStreams            int64
	DisablePathMTUDiscovery       bool
	DisableGSO                    bool
}

type quicParamsJSON struct {
	Congestion                    string          `json:"congestion"`
	Debug                         bool            `json:"debug"`
	BbrProfile                    string          `json:"bbrProfile"`
	BrutalUp                      json.RawMessage `json:"brutalUp"`
	BrutalDown                    json.RawMessage `json:"brutalDown"`
	BrutalDisableLossCompensation bool            `json:"brutalDisableLossCompensation"`
	InitStreamReceiveWindow       uint64          `json:"initStreamReceiveWindow"`
	MaxStreamReceiveWindow        uint64          `json:"maxStreamReceiveWindow"`
	InitConnectionReceiveWindow   uint64          `json:"initConnectionReceiveWindow"`
	MaxConnectionReceiveWindow    uint64          `json:"maxConnectionReceiveWindow"`
	MaxIdleTimeout                int64           `json:"maxIdleTimeout"`
	KeepAlivePeriod               int64           `json:"keepAlivePeriod"`
	DisablePathMTUDiscovery       bool            `json:"disablePathMTUDiscovery"`
	DisableChromeParrot           bool            `json:"disableChromeParrot"`
	DisableGSO                    bool            `json:"disableGSO"`
	MaxIncomingStreams            int64           `json:"maxIncomingStreams"`
	DisableStatelessReset         bool            `json:"disableStatelessReset"`
}

var bandwidthRegexp = regexp.MustCompile(`(?i)^\s*(\d+(?:\.\d+)?)\s*([kmgt]?)(i?)(b(?:ps|yte|ytes)?)\s*$`)

func parseBandwidthBps(raw json.RawMessage) (uint64, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return 0, nil
	}
	if trimmed[0] != '"' {
		var n uint64
		if err := json.Unmarshal(raw, &n); err != nil {
			return 0, fmt.Errorf("invalid bandwidth %s", trimmed)
		}
		return n, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0, err
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if n, err := strconv.ParseUint(s, 10, 64); err == nil {
		return n, nil
	}
	m := bandwidthRegexp.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("invalid bandwidth %q", s)
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil || val < 0 {
		return 0, fmt.Errorf("invalid bandwidth %q", s)
	}
	base := 1000.0
	if m[3] != "" {
		base = 1024.0
	}
	var mult float64 = 1
	switch strings.ToLower(m[2]) {
	case "k":
		mult = base
	case "m":
		mult = base * base
	case "g":
		mult = base * base * base
	case "t":
		mult = base * base * base * base
	}
	bytesPerSec := val * mult
	// Lowercase "bps" / "b" means bits; uppercase "Bps" / "B" means bytes.
	if m[4][0] == 'b' {
		bytesPerSec /= 8
	}
	return uint64(bytesPerSec), nil
}

func parseQuicParams(raw json.RawMessage) (*QuicParams, error) {
	var cfg quicParamsJSON
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}

	profile := strings.ToLower(strings.TrimSpace(cfg.BbrProfile))
	switch profile {
	case "", "conservative", "standard", "aggressive":
		if profile == "" {
			profile = "standard"
		}
	default:
		return nil, fmt.Errorf("unknown bbrProfile %q", cfg.BbrProfile)
	}

	up, err := parseBandwidthBps(cfg.BrutalUp)
	if err != nil {
		return nil, fmt.Errorf("brutalUp: %w", err)
	}
	down, err := parseBandwidthBps(cfg.BrutalDown)
	if err != nil {
		return nil, fmt.Errorf("brutalDown: %w", err)
	}
	if up > 0 && up < 65536 {
		return nil, fmt.Errorf("brutalUp must be at least 65536 bytes per second")
	}
	if down > 0 && down < 65536 {
		return nil, fmt.Errorf("brutalDown must be at least 65536 bytes per second")
	}

	cong := strings.ToLower(strings.TrimSpace(cfg.Congestion))
	switch cong {
	case "", "brutal", "reno", "bbr":
	case "force-brutal":
		if up == 0 {
			return nil, fmt.Errorf("force-brutal requires brutalUp")
		}
	default:
		return nil, fmt.Errorf("unknown congestion %q", cfg.Congestion)
	}

	if cfg.InitStreamReceiveWindow > 0 && cfg.InitStreamReceiveWindow < 16384 {
		return nil, fmt.Errorf("initStreamReceiveWindow must be at least 16384")
	}
	if cfg.MaxStreamReceiveWindow > 0 && cfg.MaxStreamReceiveWindow < 16384 {
		return nil, fmt.Errorf("maxStreamReceiveWindow must be at least 16384")
	}
	if cfg.InitConnectionReceiveWindow > 0 && cfg.InitConnectionReceiveWindow < 16384 {
		return nil, fmt.Errorf("initConnectionReceiveWindow must be at least 16384")
	}
	if cfg.MaxConnectionReceiveWindow > 0 && cfg.MaxConnectionReceiveWindow < 16384 {
		return nil, fmt.Errorf("maxConnectionReceiveWindow must be at least 16384")
	}
	if cfg.MaxIdleTimeout != 0 && (cfg.MaxIdleTimeout < 4 || cfg.MaxIdleTimeout > 120) {
		return nil, fmt.Errorf("maxIdleTimeout must be between 4 and 120")
	}
	if cfg.KeepAlivePeriod != 0 && (cfg.KeepAlivePeriod < 2 || cfg.KeepAlivePeriod > 60) {
		return nil, fmt.Errorf("keepAlivePeriod must be between 2 and 60")
	}
	if cfg.MaxIncomingStreams != 0 && cfg.MaxIncomingStreams < 8 {
		return nil, fmt.Errorf("maxIncomingStreams must be at least 8")
	}

	return &QuicParams{
		Congestion:                    cong,
		BbrProfile:                    profile,
		BrutalUp:                      up,
		BrutalDown:                    down,
		Debug:                         cfg.Debug,
		BrutalDisableLossCompensation: cfg.BrutalDisableLossCompensation,
		InitStreamReceiveWindow:       cfg.InitStreamReceiveWindow,
		MaxStreamReceiveWindow:        cfg.MaxStreamReceiveWindow,
		InitConnReceiveWindow:         cfg.InitConnectionReceiveWindow,
		MaxConnReceiveWindow:          cfg.MaxConnectionReceiveWindow,
		MaxIdleTimeout:                cfg.MaxIdleTimeout,
		KeepAlivePeriod:               cfg.KeepAlivePeriod,
		MaxIncomingStreams:            cfg.MaxIncomingStreams,
		DisablePathMTUDiscovery:       cfg.DisablePathMTUDiscovery,
		DisableGSO:                    cfg.DisableGSO,
	}, nil
}

// Config clones c (or allocates a new quic.Config) and applies overrides.
func (q *QuicParams) Config(c *quic.Config) *quic.Config {
	if q == nil {
		return c
	}
	if c == nil {
		c = new(quic.Config)
	} else {
		c = c.Clone()
	}
	if q.InitStreamReceiveWindow != 0 {
		c.InitialStreamReceiveWindow = q.InitStreamReceiveWindow
	}
	if q.MaxStreamReceiveWindow != 0 {
		c.MaxStreamReceiveWindow = q.MaxStreamReceiveWindow
	}
	if q.InitConnReceiveWindow != 0 {
		c.InitialConnectionReceiveWindow = q.InitConnReceiveWindow
	}
	if q.MaxConnReceiveWindow != 0 {
		c.MaxConnectionReceiveWindow = q.MaxConnReceiveWindow
	}
	if q.MaxIncomingStreams != 0 {
		c.MaxIncomingStreams = q.MaxIncomingStreams
	}
	if q.MaxIdleTimeout != 0 {
		c.MaxIdleTimeout = time.Duration(q.MaxIdleTimeout) * time.Second
	}
	if q.KeepAlivePeriod != 0 {
		c.KeepAlivePeriod = time.Duration(q.KeepAlivePeriod) * time.Second
	}
	if q.DisablePathMTUDiscovery {
		c.DisablePathMTUDiscovery = true
	}
	return c
}

// Congestion applies the configured congestion control to c. Returns false if
// no override should be applied (e.g., nil params or Hysteria2 negotiated brutal).
func (q *QuicParams) CongestionControl(c *quic.Conn) bool {
	if q == nil {
		return false
	}
	switch q.Congestion {
	case "reno":
		common.SetCongestionController(c, "new_reno", 0, "")
	case "", "bbr":
		common.SetCongestionController(c, "bbr", 0, q.BbrProfile)
	case "force-brutal":
		sender := congestion.NewBrutalSender(q.BrutalUp, q.Debug, log.SingLogger)
		if q.BrutalDisableLossCompensation {
			// Hide extended loss-compensation callback when a fixed rate is requested.
			c.SetCongestionControl(struct{ cc.CongestionControl }{sender})
		} else {
			c.SetCongestionControl(sender)
		}
	default:
		return false
	}
	return true
}
