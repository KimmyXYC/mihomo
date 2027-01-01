package mux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
)

const (
	StatusNew       byte = 0x01
	StatusKeep      byte = 0x02
	StatusEnd       byte = 0x03
	StatusKeepAlive byte = 0x04

	OptionData  byte = 0x01
	OptionError byte = 0x02

	NetworkTCP byte = 0x01
	NetworkUDP byte = 0x02

	AddrTypeIPv4   byte = 0x01
	AddrTypeDomain byte = 0x02
	AddrTypeIPv6   byte = 0x03

	maxMetaLen  = 512
	maxChunkLen = 8 * 1024
)

// Target describes a TCP destination for a Mux.Cool New frame.
type Target struct {
	Host string
	IP   netip.Addr
	Port uint16
}

func (t Target) Validate() error {
	if t.Port == 0 {
		return errors.New("mux: missing target port")
	}
	if t.Host != "" {
		if len(t.Host) > 255 {
			return errors.New("mux: target host too long")
		}
		return nil
	}
	if !t.IP.IsValid() {
		return errors.New("mux: missing target address")
	}
	return nil
}

func (t Target) String() string {
	host := t.Host
	if host == "" && t.IP.IsValid() {
		host = t.IP.Unmap().String()
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", t.Port))
}

type FrameHeader struct {
	SessionID uint16
	Status    byte
	Option    byte
}

func encodeNewFrame(id uint16, target Target) ([]byte, error) {
	if err := target.Validate(); err != nil {
		return nil, err
	}
	var addrType byte
	var addrBytes []byte
	if target.Host != "" {
		if ip, err := netip.ParseAddr(target.Host); err == nil {
			target.IP = ip.Unmap()
		} else {
			addrType = AddrTypeDomain
			addrBytes = make([]byte, 1+len(target.Host))
			addrBytes[0] = byte(len(target.Host))
			copy(addrBytes[1:], target.Host)
		}
	}
	if addrType == 0 {
		ip := target.IP.Unmap()
		if ip.Is4() {
			addrType = AddrTypeIPv4
			a4 := ip.As4()
			addrBytes = a4[:]
		} else if ip.Is6() {
			addrType = AddrTypeIPv6
			a16 := ip.As16()
			addrBytes = a16[:]
		} else {
			return nil, errors.New("mux: invalid target IP")
		}
	}

	// Metadata: SessionID(2) + Status(1) + Option(1) + Network(1) + Port(2) + AddrType(1) + Addr(n)
	metaLen := 2 + 1 + 1 + 1 + 2 + 1 + len(addrBytes)
	out := make([]byte, 2+metaLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(metaLen))
	binary.BigEndian.PutUint16(out[2:4], id)
	out[4] = StatusNew
	out[5] = 0 // no payload; server opens connection immediately
	out[6] = NetworkTCP
	binary.BigEndian.PutUint16(out[7:9], target.Port)
	out[9] = addrType
	copy(out[10:], addrBytes)
	return out, nil
}

func encodeDataFrame(id uint16, payload []byte) []byte {
	// Metadata: len(2) + SessionID(2) + StatusKeep(1) + OptionData(1) = 6 bytes
	// Payload: len(2) + payload
	out := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(out[0:2], 4)
	binary.BigEndian.PutUint16(out[2:4], id)
	out[4] = StatusKeep
	out[5] = OptionData
	binary.BigEndian.PutUint16(out[6:8], uint16(len(payload)))
	copy(out[8:], payload)
	return out
}

func encodeEndFrame(id uint16, failed bool) []byte {
	var opt byte
	if failed {
		opt = OptionError
	}
	var out [6]byte
	binary.BigEndian.PutUint16(out[0:2], 4)
	binary.BigEndian.PutUint16(out[2:4], id)
	out[4] = StatusEnd
	out[5] = opt
	return out[:]
}

func readFrameHeader(r io.Reader) (FrameHeader, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return FrameHeader{}, err
	}
	metaLen := binary.BigEndian.Uint16(lenBuf[:])
	if metaLen < 4 || metaLen > maxMetaLen {
		return FrameHeader{}, fmt.Errorf("mux: invalid metadata length %d", metaLen)
	}
	var metaBuf [maxMetaLen]byte
	if _, err := io.ReadFull(r, metaBuf[:metaLen]); err != nil {
		if err == io.EOF {
			return FrameHeader{}, io.ErrUnexpectedEOF
		}
		return FrameHeader{}, err
	}
	return FrameHeader{
		SessionID: binary.BigEndian.Uint16(metaBuf[0:2]),
		Status:    metaBuf[2],
		Option:    metaBuf[3],
	}, nil
}

func readFramePayload(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 {
		return nil, nil
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return data, nil
}
