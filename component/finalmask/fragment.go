package finalmask

import (
	"context"
	"encoding/json"
	"fmt"
	"net"

	"github.com/metacubex/mihomo/component/fragment"
	C "github.com/metacubex/mihomo/constant"
)

func init() {
	RegisterTCP("fragment", buildFragmentTCP, true)
}

type fragmentTCPMask struct {
	cfg *fragment.Config
}

func (m *fragmentTCPMask) WrapConn(_ context.Context, conn net.Conn, _ string, _ C.Dialer, _ DialMeta) (net.Conn, error) {
	return fragment.NewConn(conn, m.cfg), nil
}

type fragmentSettingsJSON struct {
	Packets  string     `json:"packets"`
	Length   IntRange   `json:"length"`
	Delay    IntRange   `json:"delay"`
	Interval IntRange   `json:"interval"`
	Lengths  []IntRange `json:"lengths"`
	Delays   []IntRange `json:"delays"`
	Intervals []IntRange `json:"intervals"`
	MaxSplit IntRange   `json:"maxSplit"`
}

func buildFragmentTCP(raw json.RawMessage) (TCPMask, error) {
	var s fragmentSettingsJSON
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}

	opts := fragment.Options{
		Packets: s.Packets,
	}
	if len(s.Lengths) > 0 {
		for _, r := range s.Lengths {
			if r.From < 0 {
				return nil, fmt.Errorf("negative fragment length")
			}
			opts.Lengths = append(opts.Lengths, r.String())
		}
	} else if s.Length.Set {
		if s.Length.From < 0 {
			return nil, fmt.Errorf("negative fragment length")
		}
		opts.Length = s.Length.String()
	}

	delayList := s.Delays
	if len(delayList) == 0 {
		delayList = s.Intervals
	}
	if len(delayList) > 0 {
		for _, r := range delayList {
			if r.From < 0 {
				return nil, fmt.Errorf("negative fragment delay")
			}
			opts.Intervals = append(opts.Intervals, r.String())
		}
	} else if s.Delay.Set {
		if s.Delay.From < 0 {
			return nil, fmt.Errorf("negative fragment delay")
		}
		opts.Interval = s.Delay.String()
	} else if s.Interval.Set {
		if s.Interval.From < 0 {
			return nil, fmt.Errorf("negative fragment interval")
		}
		opts.Interval = s.Interval.String()
	}

	if s.MaxSplit.Set {
		opts.MaxSplit = s.MaxSplit.String()
	}

	cfg, err := fragment.ParseFinalMaskConfig(opts)
	if err != nil {
		return nil, err
	}
	return &fragmentTCPMask{cfg: cfg}, nil
}
