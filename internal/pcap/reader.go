package pcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

const (
	magicMicrosecondLE = 0xa1b2c3d4
	magicMicrosecondBE = 0xd4c3b2a1
	magicNanosecondLE  = 0xa1b23c4d
	magicNanosecondBE  = 0x4d3cb2a1
)

// Packet is one captured frame with metadata.
type Packet struct {
	Timestamp time.Time
	CaptureLen int
	Length     int
	Data       []byte
}

// Reader scans a classic libpcap file without CGO.
type Reader struct {
	r       io.Reader
	closer  io.Closer
	nano    bool
	swap    bool
	snaplen uint32
}

// OpenFile opens path for sequential packet reads.
func OpenFile(path string) (*Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	rd, err := NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	rd.closer = f
	return rd, nil
}

// NewReader wraps an io.Reader after validating the global header.
func NewReader(r io.Reader) (*Reader, error) {
	var gh [24]byte
	if _, err := io.ReadFull(r, gh[:]); err != nil {
		return nil, fmt.Errorf("pcap global header: %w", err)
	}
	magic := binary.LittleEndian.Uint32(gh[0:4])
	rd := &Reader{r: r}
	switch magic {
	case magicMicrosecondLE:
		rd.nano = false
		rd.swap = false
	case magicNanosecondLE:
		rd.nano = true
		rd.swap = false
	case magicMicrosecondBE:
		rd.nano = false
		rd.swap = true
	case magicNanosecondBE:
		rd.nano = true
		rd.swap = true
	default:
		return nil, errors.New("unsupported pcap magic")
	}
	u16 := func(b []byte) uint16 {
		if rd.swap {
			return binary.BigEndian.Uint16(b)
		}
		return binary.LittleEndian.Uint16(b)
	}
	u32 := func(b []byte) uint32 {
		if rd.swap {
			return binary.BigEndian.Uint32(b)
		}
		return binary.LittleEndian.Uint32(b)
	}
	versionMajor := u16(gh[4:6])
	if versionMajor != 2 {
		return nil, fmt.Errorf("unsupported pcap version major %d", versionMajor)
	}
	rd.snaplen = u32(gh[16:20])
	if rd.snaplen == 0 {
		rd.snaplen = 65535
	}
	return rd, nil
}

// Close releases underlying file when opened via OpenFile.
func (rd *Reader) Close() error {
	if rd.closer != nil {
		return rd.closer.Close()
	}
	return nil
}

// Next returns the next packet or io.EOF when finished.
func (rd *Reader) Next() (Packet, error) {
	var ph [16]byte
	if _, err := io.ReadFull(rd.r, ph[:]); err != nil {
		return Packet{}, err
	}
	u32 := func(b []byte) uint32 {
		if rd.swap {
			return binary.BigEndian.Uint32(b)
		}
		return binary.LittleEndian.Uint32(b)
	}
	tsSec := u32(ph[0:4])
	tsSub := u32(ph[4:8])
	inclLen := u32(ph[8:12])
	origLen := u32(ph[12:16])
	if inclLen > rd.snaplen {
		return Packet{}, fmt.Errorf("invalid capture length %d", inclLen)
	}
	buf := make([]byte, inclLen)
	if _, err := io.ReadFull(rd.r, buf); err != nil {
		return Packet{}, err
	}
	var ts time.Time
	if rd.nano {
		ts = time.Unix(int64(tsSec), int64(tsSub))
	} else {
		ts = time.Unix(int64(tsSec), int64(tsSub)*1000)
	}
	return Packet{
		Timestamp:  ts,
		CaptureLen: int(inclLen),
		Length:     int(origLen),
		Data:       buf,
	}, nil
}

// ParseIPv4 extracts L3/L4 fields when an Ethernet IPv4 frame is present.
func ParseIPv4(pkt Packet) (src, dst string, proto uint8, sport, dport uint16, payload []byte, ok bool) {
	data := pkt.Data
	if len(data) < 14 {
		return
	}
	ethType := binary.BigEndian.Uint16(data[12:14])
	if ethType != 0x0800 {
		return
	}
	ip := data[14:]
	if len(ip) < 20 {
		return
	}
	ihl := int(ip[0]&0x0f) * 4
	if len(ip) < ihl {
		return
	}
	proto = ip[9]
	src = fmt.Sprintf("%d.%d.%d.%d", ip[12], ip[13], ip[14], ip[15])
	dst = fmt.Sprintf("%d.%d.%d.%d", ip[16], ip[17], ip[18], ip[19])
	l4 := ip[ihl:]
	switch proto {
	case 6, 17: // TCP, UDP
		if len(l4) < 4 {
			return
		}
		sport = binary.BigEndian.Uint16(l4[0:2])
		dport = binary.BigEndian.Uint16(l4[2:4])
		if proto == 6 && len(l4) >= 20 {
			off := int(l4[12]>>4) * 4
			if off <= len(l4) {
				payload = l4[off:]
			}
		} else if proto == 17 && len(l4) > 8 {
			payload = l4[8:]
		}
	default:
		payload = l4
	}
	ok = true
	return
}

// ParseDNSQuery extracts the first QNAME from a UDP DNS payload when possible.
func ParseDNSQuery(payload []byte) (qname string, ok bool) {
	if len(payload) < 12 {
		return
	}
	// QR bit must be 0 (query)
	if payload[2]&0x80 != 0 {
		return
	}
	off := 12
	var labels []string
	for off < len(payload) {
		l := int(payload[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 || off+l > len(payload) {
			return
		}
		labels = append(labels, string(payload[off:off+l]))
		off += l
	}
	if len(labels) == 0 {
		return
	}
	qname = labels[0]
	for _, lb := range labels[1:] {
		qname += "." + lb
	}
	ok = true
	return
}
