package tls

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"time"
)

const (
	maxPcapPacket = 16 << 20 // largest single captured packet accepted
	maxPcapBlock  = 64 << 20 // largest pcapng block accepted
)

// PcapFingerprint is one TLS ClientHello found in a capture file, with the
// matching ServerHello fingerprint when that direction is present.
type PcapFingerprint struct {
	Timestamp  time.Time
	Src        string
	Dst        string
	ServerName string
	JA3        *JA3Result
	JA4        string
	JA3S       *JA3Result
}

// FingerprintPcap reads a saved capture (classic pcap or pcapng) and returns
// one fingerprint per TLS ClientHello in it. It only reads the stream and does
// not touch the network.
func FingerprintPcap(r io.Reader) ([]PcapFingerprint, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("read capture header: %w", err)
	}

	sink := &packetSink{flows: make(map[flowKey][]tcpSegment)}
	switch {
	case magic[0] == 0x0a && magic[1] == 0x0d && magic[2] == 0x0d && magic[3] == 0x0a:
		if err := parsePcapng(br, sink); err != nil {
			return nil, err
		}
	case isPcapMagic(magic):
		if err := parsePcap(br, sink); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported capture format (magic %x)", magic)
	}
	return sink.fingerprints(), nil
}

func isPcapMagic(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch {
	case b[0] == 0xd4 && b[1] == 0xc3 && b[2] == 0xb2 && b[3] == 0xa1, // LE micro
		b[0] == 0xa1 && b[1] == 0xb2 && b[2] == 0xc3 && b[3] == 0xd4, // BE micro
		b[0] == 0x4d && b[1] == 0x3c && b[2] == 0xb2 && b[3] == 0xa1, // LE nano
		b[0] == 0xa1 && b[1] == 0xb2 && b[2] == 0x3c && b[3] == 0x4d: // BE nano
		return true
	}
	return false
}

// --- Packet decoding ---

type flowKey struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
}

type tcpSegment struct {
	seq  uint32
	ts   time.Time
	data []byte
}

type packetSink struct {
	flows map[flowKey][]tcpSegment
}

type tcpInfo struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
	seq              uint32
	payload          []byte
}

func (s *packetSink) add(linkType uint32, ts time.Time, pkt []byte) {
	info, ok := decodePacket(linkType, pkt)
	if !ok || len(info.payload) == 0 {
		return
	}
	key := flowKey{src: info.src, srcPort: info.srcPort, dst: info.dst, dstPort: info.dstPort}
	s.flows[key] = append(s.flows[key], tcpSegment{seq: info.seq, ts: ts, data: info.payload})
}

// linkPayload strips the link-layer header and returns the IP packet.
func linkPayload(linkType uint32, pkt []byte) ([]byte, bool) {
	switch linkType {
	case 1: // Ethernet
		if len(pkt) < 14 {
			return nil, false
		}
		etherType := binary.BigEndian.Uint16(pkt[12:14])
		off := 14
		for etherType == 0x8100 || etherType == 0x88a8 || etherType == 0x9100 {
			if len(pkt) < off+4 {
				return nil, false
			}
			etherType = binary.BigEndian.Uint16(pkt[off+2 : off+4])
			off += 4
		}
		if etherType != 0x0800 && etherType != 0x86dd {
			return nil, false
		}
		return pkt[off:], true
	case 0, 108: // BSD loopback / OpenBSD loop
		if len(pkt) < 4 {
			return nil, false
		}
		return pkt[4:], true
	case 12, 101, 228, 229: // raw IP (DLT_RAW, DLT_IPV4, DLT_IPV6)
		return pkt, true
	case 113: // Linux cooked capture (SLL)
		if len(pkt) < 16 {
			return nil, false
		}
		proto := binary.BigEndian.Uint16(pkt[14:16])
		if proto != 0x0800 && proto != 0x86dd {
			return nil, false
		}
		return pkt[16:], true
	case 276: // Linux cooked capture v2 (SLL2)
		if len(pkt) < 20 {
			return nil, false
		}
		proto := binary.BigEndian.Uint16(pkt[0:2])
		if proto != 0x0800 && proto != 0x86dd {
			return nil, false
		}
		return pkt[20:], true
	}
	return nil, false
}

func decodePacket(linkType uint32, pkt []byte) (tcpInfo, bool) {
	ip, ok := linkPayload(linkType, pkt)
	if !ok || len(ip) == 0 {
		return tcpInfo{}, false
	}

	switch ip[0] >> 4 {
	case 4:
		if len(ip) < 20 {
			return tcpInfo{}, false
		}
		ihl := int(ip[0]&0x0f) << 2
		if ihl < 20 || ihl > len(ip) {
			return tcpInfo{}, false
		}
		total := int(binary.BigEndian.Uint16(ip[2:4]))
		if total == 0 || total > len(ip) {
			total = len(ip)
		}
		if total < ihl {
			return tcpInfo{}, false
		}
		// Drop fragmented packets (MF flag or non-zero fragment offset).
		if binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 || ip[9] != 6 {
			return tcpInfo{}, false
		}
		src, ok1 := netip.AddrFromSlice(ip[12:16])
		dst, ok2 := netip.AddrFromSlice(ip[16:20])
		if !ok1 || !ok2 {
			return tcpInfo{}, false
		}
		return decodeTCP(ip[ihl:total], src, dst)

	case 6:
		if len(ip) < 40 {
			return tcpInfo{}, false
		}
		payloadLen := int(binary.BigEndian.Uint16(ip[4:6]))
		end := 40 + payloadLen
		if payloadLen == 0 || end > len(ip) {
			end = len(ip)
		}
		src, ok1 := netip.AddrFromSlice(ip[8:24])
		dst, ok2 := netip.AddrFromSlice(ip[24:40])
		if !ok1 || !ok2 {
			return tcpInfo{}, false
		}
		next := ip[6]
		pos := 40
		for {
			switch next {
			case 6:
				if pos > end {
					return tcpInfo{}, false
				}
				return decodeTCP(ip[pos:end], src, dst)
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if pos+2 > end {
					return tcpInfo{}, false
				}
				hdrLen := (int(ip[pos+1]) + 1) * 8
				if pos+hdrLen > end {
					return tcpInfo{}, false
				}
				next = ip[pos]
				pos += hdrLen
			case 51: // authentication header
				if pos+2 > end {
					return tcpInfo{}, false
				}
				hdrLen := (int(ip[pos+1]) + 2) * 4
				if pos+hdrLen > end {
					return tcpInfo{}, false
				}
				next = ip[pos]
				pos += hdrLen
			default:
				return tcpInfo{}, false
			}
		}
	}
	return tcpInfo{}, false
}

func decodeTCP(seg []byte, src, dst netip.Addr) (tcpInfo, bool) {
	if len(seg) < 20 {
		return tcpInfo{}, false
	}
	hdrLen := int(seg[12]>>4) << 2
	if hdrLen < 20 || hdrLen > len(seg) {
		return tcpInfo{}, false
	}
	seq := binary.BigEndian.Uint32(seg[4:8])
	if seg[13]&0x02 != 0 { // SYN consumes one sequence number
		seq++
	}
	return tcpInfo{
		src:     src,
		dst:     dst,
		srcPort: binary.BigEndian.Uint16(seg[0:2]),
		dstPort: binary.BigEndian.Uint16(seg[2:4]),
		seq:     seq,
		payload: seg[hdrLen:],
	}, true
}

// --- Stream reassembly ---

type streamChunk struct {
	data []byte
	ts   time.Time
}

// assembleStream orders TCP segments by sequence number, drops retransmitted
// bytes, and returns the contiguous payload runs.
func assembleStream(segs []tcpSegment) []streamChunk {
	ordered := append([]tcpSegment(nil), segs...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return int32(ordered[i].seq-ordered[j].seq) < 0
	})

	var chunks []streamChunk
	var cur []byte
	var curTS time.Time
	var next uint32
	started := false

	for _, seg := range ordered {
		seq := seg.seq
		data := seg.data
		if started {
			off := int(int32(seq - next))
			if off < 0 {
				skip := -off
				if skip >= len(data) {
					continue // retransmission already covered
				}
				data = data[skip:]
			} else if off > 0 {
				chunks = append(chunks, streamChunk{data: cur, ts: curTS})
				cur, curTS, started = nil, time.Time{}, false
			}
		}
		if !started {
			cur = append(cur, data...)
			curTS = seg.ts
			next = seq + uint32(len(data))
			started = true
			continue
		}
		cur = append(cur, data...)
		next += uint32(len(data))
	}
	if started {
		chunks = append(chunks, streamChunk{data: cur, ts: curTS})
	}
	return chunks
}

func findClientHello(chunks []streamChunk) (*ClientHello, time.Time) {
	for _, ch := range chunks {
		data := ch.data
		for i := 0; i+6 <= len(data); i++ {
			if data[i] != 0x16 || data[i+1] != 0x03 || data[i+2] > 0x04 || data[i+5] != 0x01 {
				continue
			}
			if hello, err := ParseClientHello(data[i:]); err == nil {
				return hello, ch.ts
			}
		}
	}
	return nil, time.Time{}
}

func findServerHello(chunks []streamChunk) *ServerHello {
	for _, ch := range chunks {
		data := ch.data
		for i := 0; i+6 <= len(data); i++ {
			if data[i] != 0x16 || data[i+1] != 0x03 || data[i+2] > 0x04 || data[i+5] != 0x02 {
				continue
			}
			if hello, err := ParseServerHello(data[i:]); err == nil {
				return hello
			}
		}
	}
	return nil
}

func (s *packetSink) fingerprints() []PcapFingerprint {
	chunks := make(map[flowKey][]streamChunk, len(s.flows))
	for k, segs := range s.flows {
		chunks[k] = assembleStream(segs)
	}

	out := make([]PcapFingerprint, 0)
	for k, ch := range chunks {
		hello, ts := findClientHello(ch)
		if hello == nil {
			continue
		}
		rev := flowKey{src: k.dst, srcPort: k.dstPort, dst: k.src, dstPort: k.srcPort}
		fp := PcapFingerprint{
			Timestamp:  ts,
			Src:        net.JoinHostPort(k.src.String(), strconv.Itoa(int(k.srcPort))),
			Dst:        net.JoinHostPort(k.dst.String(), strconv.Itoa(int(k.dstPort))),
			ServerName: hello.ServerName,
			JA3:        Compute(hello),
			JA4:        ComputeJA4(hello),
		}
		if serverHello := findServerHello(chunks[rev]); serverHello != nil {
			fp.JA3S = ComputeJA3S(serverHello)
		}
		out = append(out, fp)
	}

	sort.Slice(out, func(i, j int) bool {
		if !out[i].Timestamp.Equal(out[j].Timestamp) {
			return out[i].Timestamp.Before(out[j].Timestamp)
		}
		if out[i].Src != out[j].Src {
			return out[i].Src < out[j].Src
		}
		return out[i].Dst < out[j].Dst
	})
	return out
}

// --- Classic pcap ---

func parsePcap(r io.Reader, sink *packetSink) error {
	var hdr [24]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return fmt.Errorf("read pcap header: %w", err)
	}

	magicLE := binary.LittleEndian.Uint32(hdr[0:4])
	magicBE := binary.BigEndian.Uint32(hdr[0:4])
	var bo binary.ByteOrder
	var nano bool
	switch {
	case magicLE == 0xa1b2c3d4:
		bo = binary.LittleEndian
	case magicBE == 0xa1b2c3d4:
		bo = binary.BigEndian
	case magicLE == 0xa1b23c4d:
		bo, nano = binary.LittleEndian, true
	case magicBE == 0xa1b23c4d:
		bo, nano = binary.BigEndian, true
	default:
		return fmt.Errorf("invalid pcap magic 0x%08x", magicLE)
	}

	linkType := bo.Uint32(hdr[20:24]) & 0x03ffffff
	var ph [16]byte
	for {
		_, err := io.ReadFull(r, ph[:])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read packet header: %w", err)
		}
		inclLen := bo.Uint32(ph[8:12])
		if inclLen > maxPcapPacket {
			return fmt.Errorf("packet too large: %d bytes", inclLen)
		}
		buf := make([]byte, inclLen)
		if _, err := io.ReadFull(r, buf); err != nil {
			return fmt.Errorf("read packet data: %w", err)
		}

		sec := int64(bo.Uint32(ph[0:4]))
		frac := int64(bo.Uint32(ph[4:8]))
		var ts time.Time
		if nano {
			ts = time.Unix(sec, frac).UTC()
		} else {
			ts = time.Unix(sec, frac*1000).UTC()
		}
		sink.add(linkType, ts, buf)
	}
}

// --- pcapng ---

type pcapngInterface struct {
	linkType uint32
	tsExp    uint8
	tsPower2 bool
}

func parsePcapng(r io.Reader, sink *packetSink) error {
	var bo binary.ByteOrder
	var interfaces []pcapngInterface

	for {
		var typeRaw [4]byte
		_, err := io.ReadFull(r, typeRaw[:])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("pcapng: read block type: %w", err)
		}

		// Section Header Block: 0A 0D 0D 0A, same in both byte orders.
		if typeRaw == [4]byte{0x0a, 0x0d, 0x0d, 0x0a} {
			var head [8]byte // total length + byte-order magic
			if _, err := io.ReadFull(r, head[:]); err != nil {
				return fmt.Errorf("pcapng: read section header: %w", err)
			}
			switch binary.LittleEndian.Uint32(head[4:8]) {
			case 0x1a2b3c4d:
				bo = binary.LittleEndian
			case 0x4d3c2b1a:
				bo = binary.BigEndian
			default:
				return fmt.Errorf("pcapng: invalid byte-order magic %x", head[4:8])
			}
			total := bo.Uint32(head[0:4])
			if total < 28 || total > maxPcapBlock {
				return fmt.Errorf("pcapng: invalid section header length %d", total)
			}
			rest := make([]byte, int(total)-12)
			if _, err := io.ReadFull(r, rest); err != nil {
				return fmt.Errorf("pcapng: truncated section header: %w", err)
			}
			if bo.Uint32(rest[len(rest)-4:]) != total {
				return fmt.Errorf("pcapng: section header length mismatch")
			}
			interfaces = nil
			continue
		}

		if bo == nil {
			return fmt.Errorf("pcapng: first block is not a section header")
		}
		var lenRaw [4]byte
		if _, err := io.ReadFull(r, lenRaw[:]); err != nil {
			return fmt.Errorf("pcapng: read block length: %w", err)
		}
		total := bo.Uint32(lenRaw[:])
		if total < 12 || total > maxPcapBlock {
			return fmt.Errorf("pcapng: invalid block length %d", total)
		}
		blockType := bo.Uint32(typeRaw[:])
		rest := make([]byte, int(total)-8) // body + trailing length
		if _, err := io.ReadFull(r, rest); err != nil {
			return fmt.Errorf("pcapng: truncated block: %w", err)
		}
		if bo.Uint32(rest[len(rest)-4:]) != total {
			return fmt.Errorf("pcapng: block length mismatch")
		}
		body := rest[:len(rest)-4]

		switch blockType {
		case 0x00000001: // Interface Description Block
			iface, ok := parsePcapngInterface(bo, body)
			if !ok {
				return fmt.Errorf("pcapng: truncated interface description block")
			}
			interfaces = append(interfaces, iface)

		case 0x00000006: // Enhanced Packet Block
			if len(body) < 20 {
				return fmt.Errorf("pcapng: truncated enhanced packet block")
			}
			ifaceID := int(bo.Uint32(body[0:4]))
			if ifaceID >= len(interfaces) {
				return fmt.Errorf("pcapng: packet references unknown interface %d", ifaceID)
			}
			v := uint64(bo.Uint32(body[4:8]))<<32 | uint64(bo.Uint32(body[8:12]))
			capLen := int(bo.Uint32(body[12:16]))
			if capLen < 0 || 20+capLen > len(body) {
				return fmt.Errorf("pcapng: invalid captured length %d", capLen)
			}
			iface := interfaces[ifaceID]
			sink.add(iface.linkType, pcapngTime(iface, v), body[20:20+capLen])

		case 0x00000003: // Simple Packet Block
			if len(body) < 4 {
				return fmt.Errorf("pcapng: truncated simple packet block")
			}
			if len(interfaces) == 0 {
				continue
			}
			capLen := int(bo.Uint32(body[0:4]))
			if capLen < 0 || 4+capLen > len(body) {
				return fmt.Errorf("pcapng: invalid simple packet length %d", capLen)
			}
			sink.add(interfaces[0].linkType, time.Time{}, body[4:4+capLen])
		}
	}
}

func parsePcapngInterface(bo binary.ByteOrder, body []byte) (pcapngInterface, bool) {
	if len(body) < 8 {
		return pcapngInterface{}, false
	}
	iface := pcapngInterface{
		linkType: uint32(bo.Uint16(body[0:2])),
		tsExp:    6, // default: microseconds
	}
	pos := 8
	for pos+4 <= len(body) {
		code := bo.Uint16(body[pos : pos+2])
		optLen := int(bo.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if code == 0 {
			break
		}
		if pos+optLen > len(body) {
			break
		}
		if code == 9 && optLen == 1 { // if_tsresol
			v := body[pos]
			iface.tsPower2 = v&0x80 != 0
			iface.tsExp = v & 0x7f
		}
		pos += (optLen + 3) &^ 3
	}
	return iface, true
}

func pcapngTime(iface pcapngInterface, v uint64) time.Time {
	e := int(iface.tsExp)
	if iface.tsPower2 {
		if e > 63 {
			e = 63
		}
		if e <= 33 {
			divisor := uint64(1) << e
			secs := v / divisor
			nanos := (v % divisor) * 1e9 / divisor
			return time.Unix(int64(secs), int64(nanos)).UTC()
		}
		secs := float64(v) / float64(uint64(1)<<e)
		sec := int64(secs)
		return time.Unix(sec, int64((secs-float64(sec))*1e9)).UTC()
	}

	if e > 18 {
		e = 18
	}
	pow := uint64(1)
	for i := 0; i < e; i++ {
		pow *= 10
	}
	secs := v / pow
	rem := v % pow
	var nanos uint64
	if e <= 9 {
		nanos = rem * 1e9 / pow
	} else {
		div := uint64(1)
		for i := 9; i < e; i++ {
			div *= 10
		}
		nanos = rem / div
	}
	return time.Unix(int64(secs), int64(nanos)).UTC()
}
