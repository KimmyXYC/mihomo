package outbound

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/metacubex/mihomo/component/fragment"
	C "github.com/metacubex/mihomo/constant"
)

type MaskOptions struct {
	FinalMask FinalMaskOption `proxy:"finalmask,omitempty"`
	Fragment  struct {
		Enabled bool `proxy:"enabled,omitempty"`
		fragment.Options
	} `proxy:"fragment,omitempty"`
	TLSFragment       bool   `proxy:"tls-fragment,omitempty"`
	TLSRecordFragment bool   `proxy:"tls-record-fragment,omitempty"`
	Delay             string `proxy:"tls-fragment-fallback-delay,omitempty"`
}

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
	Clients [][]HeaderCustomPacket `proxy:"clients,omitempty"`
}

type finalMaskLayer interface{ wrap(net.Conn) net.Conn }
type fragmentLayer struct{ cfg *fragment.Config }

func (l fragmentLayer) wrap(c net.Conn) net.Conn { return fragment.NewConn(c, l.cfg) }

type maskChain []finalMaskLayer

func (b *BasicOption) ConfigureMasks(o MaskOptions) error {
	if len(o.FinalMask.UDP) > 0 || o.FinalMask.QUICParams != nil {
		return fmt.Errorf("finalmask: only TCP layers are supported")
	}
	var layers maskChain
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
		layers = append(layers, layer)
	}
	if o.Fragment.Enabled {
		cfg, err := fragment.ParseConfig(o.Fragment.Options)
		if err != nil {
			return err
		}
		layers = append(layers, fragmentLayer{cfg})
	}
	if o.TLSFragment && o.TLSRecordFragment {
		return fmt.Errorf("tls-fragment and tls-record-fragment are mutually exclusive")
	}
	delay := 500 * time.Millisecond
	if o.Delay != "" {
		d, err := time.ParseDuration(o.Delay)
		if err != nil || d < 0 || d > 10*time.Second {
			return fmt.Errorf("invalid tls-fragment-fallback-delay %q", o.Delay)
		}
		delay = d
	}
	if o.TLSFragment || o.TLSRecordFragment {
		layers = append(layers, fragmentLayer{fragment.NewSNIConfig(o.TLSRecordFragment, delay)})
	}
	b.masks = layers
	return nil
}

// Layers are ordered from the socket towards the application.
func (m maskChain) wrap(c net.Conn) net.Conn {
	for _, l := range m {
		c = l.wrap(c)
	}
	return c
}

type finalMaskDialer struct {
	C.Dialer
	masks maskChain
}

func (d *finalMaskDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, address)
	if err == nil && (network == "tcp" || network == "tcp4" || network == "tcp6") {
		c = d.masks.wrap(c)
	}
	return c, err
}
