//go:build !go1.27 || legacy

package outbound

import (
	"fmt"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/fragment"
)

type FinalMaskOption struct {
	TCP        []FinalMaskLayer `proxy:"tcp,omitempty"`
	UDP        []FinalMaskLayer `proxy:"udp,omitempty"`
	QUICParams any              `proxy:"quic-params,omitempty"`
}

// FinalMaskLayer is the union of every layer's settings, discriminated by Type.
// The decoder cannot handle map[string]any, so we keep all possible fields
// side-by-side and let the per-type parser pick the relevant ones.
type FinalMaskLayer struct {
	Type     string                 `proxy:"type"`
	Settings FinalMaskLayerSettings `proxy:"settings,omitempty"`
}

// FinalMaskLayerSettings is the union struct. Only the subset matching the
// parent layer's Type is consulted at parse time.
type FinalMaskLayerSettings struct {
	fragment.Options
	Delays  []string               `proxy:"delays,omitempty"`
	Servers [][]HeaderCustomPacket `proxy:"servers,omitempty"`
	Clients [][]HeaderCustomPacket `proxy:"clients,omitempty"`
}

func (m *maskChain) configure(raw any) error {
	var o struct {
		FinalMask FinalMaskOption `proxy:"finalmask"`
	}
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	if err := decoder.Decode(map[string]any{"finalmask": raw}, &o); err != nil {
		return err
	}
	if len(o.FinalMask.UDP) > 0 || o.FinalMask.QUICParams != nil {
		return fmt.Errorf("finalmask: only TCP layers are supported")
	}
	var layers []finalMaskLayer
	for i, l := range o.FinalMask.TCP {
		var layer finalMaskLayer
		var err error
		switch l.Type {
		case "fragment":
			opts := l.Settings.Options
			if len(l.Settings.Delays) > 0 {
				opts.Intervals = l.Settings.Delays
			}
			if opts.Interval == "" {
				opts.Interval = "0"
			}
			cfg, e := fragment.ParseConfig(opts)
			layer, err = fragmentLayer{cfg}, e
		case "header-custom":
			layer, err = parseHeaderCustomLayer(l.Settings)
		default:
			err = fmt.Errorf("unknown type %q", l.Type)
		}
		if err != nil {
			return fmt.Errorf("finalmask.tcp[%d]: %w", i, err)
		}
		layers = append([]finalMaskLayer{layer}, layers...)
	}

	m.layers = layers
	return nil
}
