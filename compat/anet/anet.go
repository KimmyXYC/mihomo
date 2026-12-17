// Package anet provides Pion's interface lookups via mihomo's Android-aware
// implementation, which does not link to the private net.zoneCache symbol.
package anet

import (
	"net"

	"github.com/metacubex/mihomo/component/iface/anet"
)

func Interfaces() ([]net.Interface, error) {
	return anet.Interfaces()
}

func InterfaceAddrsByInterface(ifi *net.Interface) ([]net.Addr, error) {
	return anet.InterfaceAddrsByInterface(ifi)
}
