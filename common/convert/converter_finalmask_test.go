package convert

import (
	"net/url"
	"testing"
)

func TestConvertsV2RayFinalMaskLink(t *testing.T) {
	// Exact user-provided VLESS + VLESS Encryption + header-custom FinalMask share link.
	link := "vless://de748f7d-1848-4fcc-a35c-d849dbfe4bf1@cn0-ipv4.pek.ddns.nxtrace.org:32022?encryption=mlkem768x25519plus.native.0rtt.GkpEosjc0mUSFx9Y6Xr0rbANwG1C0njVmw4caijopkE&security=none&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22header-custom%22%2C%22settings%22%3A%7B%22clients%22%3A%5B%5B%7B%22type%22%3A%22str%22%2C%22packet%22%3A%22SSH-2.0-PuTTY%5Cr%5Cn%22%7D%5D%5D%2C%22servers%22%3A%5B%5B%7B%22type%22%3A%22str%22%2C%22packet%22%3A%22SSH-2.0-PuTTY%5Cr%5Cn%22%7D%5D%5D%7D%7D%5D%7D&type=tcp&headerType=none#test2"

	proxies, err := ConvertsV2Ray([]byte(link))
	if err != nil {
		t.Fatalf("ConvertsV2Ray failed: %v", err)
	}
	if len(proxies) != 1 {
		t.Fatalf("expected 1 proxy, got %d", len(proxies))
	}
	p := proxies[0]
	if p["name"] != "test2" || p["type"] != "vless" || p["server"] != "cn0-ipv4.pek.ddns.nxtrace.org" {
		t.Fatalf("unexpected basic fields: %+v", p)
	}
	if p["encryption"] != "mlkem768x25519plus.native.0rtt.GkpEosjc0mUSFx9Y6Xr0rbANwG1C0njVmw4caijopkE" {
		t.Fatalf("unexpected encryption: %v", p["encryption"])
	}
	if _, ok := p["finalmask"].(map[string]any); !ok {
		t.Fatalf("expected finalmask map, got %T", p["finalmask"])
	}
}

func TestConvertsV2RayRejectsBadOrUntrustedFinalMask(t *testing.T) {
	badLinks := []string{
		// Invalid JSON
		"vless://de748f7d-1848-4fcc-a35c-d849dbfe4bf1@example.org:443?fm=%7Bbad&type=tcp#badjson",
		// Duplicate fm
		"vless://de748f7d-1848-4fcc-a35c-d849dbfe4bf1@example.org:443?fm=" + url.QueryEscape(`{"tcp":[]}`) + "&fm=" + url.QueryEscape(`{"tcp":[]}`) + "&type=tcp#dup",
		// Unsupported / untrusted Lua noise script
		"vless://de748f7d-1848-4fcc-a35c-d849dbfe4bf1@example.org:443?fm=" + url.QueryEscape(`{"udp":[{"type":"noise","settings":{"script":"return 1"}}]}`) + "&type=tcp#lua",
		// Unknown mask
		"vless://de748f7d-1848-4fcc-a35c-d849dbfe4bf1@example.org:443?fm=" + url.QueryEscape(`{"tcp":[{"type":"unknown-mask"}]}`) + "&type=tcp#unknown",
	}
	for _, l := range badLinks {
		if proxies, err := ConvertsV2Ray([]byte(l)); err == nil || len(proxies) > 0 {
			t.Fatalf("expected link %q to be rejected, got proxies=%+v err=%v", l, proxies, err)
		}
	}
}
