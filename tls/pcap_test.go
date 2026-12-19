package tls

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// buildEthernetIPv4TCP builds one Ethernet + IPv4 + TCP frame with payload.
func buildEthernetIPv4TCP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, seq uint32, payload []byte) []byte {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)

	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+len(payload)))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 5 << 4 // data offset 20 bytes
	tcp[13] = 0x18   // PSH + ACK

	out := make([]byte, 0, len(eth)+len(ip)+len(tcp)+len(payload))
	out = append(out, eth...)
	out = append(out, ip...)
	out = append(out, tcp...)
	out = append(out, payload...)
	return out
}

// buildRawIPv6TCP builds a raw IPv6 + TCP packet (no link-layer header).
func buildRawIPv6TCP(srcIP, dstIP [16]byte, srcPort, dstPort uint16, seq uint32, payload []byte) []byte {
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(20+len(payload)))
	ip[6] = 6
	copy(ip[8:24], srcIP[:])
	copy(ip[24:40], dstIP[:])

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 5 << 4
	tcp[13] = 0x18

	out := make([]byte, 0, len(ip)+len(tcp)+len(payload))
	out = append(out, ip...)
	out = append(out, tcp...)
	out = append(out, payload...)
	return out
}

func appendPcapRecord(buf *bytes.Buffer, sec, usec uint32, pkt []byte) {
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec[0:4], sec)
	binary.LittleEndian.PutUint32(rec[4:8], usec)
	binary.LittleEndian.PutUint32(rec[8:12], uint32(len(pkt)))
	binary.LittleEndian.PutUint32(rec[12:16], uint32(len(pkt)))
	buf.Write(rec)
	buf.Write(pkt)
}

func buildClassicPcap(linkType uint32, records [][]byte) []byte {
	var buf bytes.Buffer
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 65535)
	binary.LittleEndian.PutUint32(hdr[20:24], linkType)
	buf.Write(hdr)
	for i, pkt := range records {
		appendPcapRecord(&buf, 1700000000, uint32(i*1000), pkt)
	}
	return buf.Bytes()
}

func decodeFixture(t *testing.T, hexStr string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestFingerprintPcapClassic(t *testing.T) {
	hello := decodeFixture(t, curlClientHelloHex)
	serverHello := buildServerHello()

	// Split the ClientHello across two TCP segments, add a retransmission,
	// and send the response in the reverse direction.
	mid := len(hello) / 2
	clientPackets := [][]byte{
		buildEthernetIPv4TCP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 51000, 443, 1000, hello[:mid]),
		buildEthernetIPv4TCP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 51000, 443, 1000, hello[:mid]),
		buildEthernetIPv4TCP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 51000, 443, 1000+uint32(mid), hello[mid:]),
		buildEthernetIPv4TCP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 443, 51000, 5000, serverHello),
	}
	raw := buildClassicPcap(1, clientPackets)

	got, err := FingerprintPcap(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("FingerprintPcap: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d fingerprints, want 1", len(got))
	}
	fp := got[0]
	if fp.Src != "10.0.0.2:51000" || fp.Dst != "10.0.0.1:443" {
		t.Errorf("flow = %s -> %s", fp.Src, fp.Dst)
	}
	if fp.JA3.Hash != "97fdf2ec3a65cf52e01241699b677063" {
		t.Errorf("JA3 = %q", fp.JA3.Hash)
	}
	if fp.JA4 != "t13i201000_2b729b4bf6f3_36bf25f296df" {
		t.Errorf("JA4 = %q", fp.JA4)
	}
	if fp.JA3S == nil || len(fp.JA3S.Hash) != 32 {
		t.Errorf("JA3S = %+v, want a 32-char hash", fp.JA3S)
	}
	if fp.Timestamp.IsZero() {
		t.Error("expected packet timestamp")
	}
}

func TestFingerprintPcapng(t *testing.T) {
	hello := decodeFixture(t, pythonClientHelloHex)
	pkt := buildEthernetIPv4TCP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 51001, 443, 1, hello)

	const wantSec = int64(1700000000)
	const wantNanos = int64(123456000) // microsecond resolution -> 123456 us
	ts := uint64(wantSec)*1_000_000 + 123456

	var body []byte
	body = appendU32(body, binary.LittleEndian, 0)
	body = appendU32(body, binary.LittleEndian, uint32(ts>>32))
	body = appendU32(body, binary.LittleEndian, uint32(ts))
	body = appendU32(body, binary.LittleEndian, uint32(len(pkt)))
	body = appendU32(body, binary.LittleEndian, uint32(len(pkt)))
	body = append(body, pkt...)
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	epb := pcapngBlock(binary.LittleEndian, 0x00000006, body)

	var idb []byte
	idb = appendU16(idb, binary.LittleEndian, 1) // Ethernet
	idb = appendU16(idb, binary.LittleEndian, 0)
	idb = appendU32(idb, binary.LittleEndian, 65535)
	idbBlock := pcapngBlock(binary.LittleEndian, 0x00000001, idb)

	shbBody := appendU32(nil, binary.LittleEndian, 0x1a2b3c4d)
	shbBody = appendU16(shbBody, binary.LittleEndian, 1)
	shbBody = appendU16(shbBody, binary.LittleEndian, 0)
	shbBody = appendU32(shbBody, binary.LittleEndian, 0xffffffff)
	shbBody = appendU32(shbBody, binary.LittleEndian, 0xffffffff)
	shb := pcapngBlock(binary.LittleEndian, 0x0a0d0d0a, shbBody)

	raw := append(append(shb, idbBlock...), epb...)

	got, err := FingerprintPcap(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("FingerprintPcap pcapng: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d fingerprints, want 1", len(got))
	}
	if got[0].JA3.Hash != "93c7d42c0df602fb91589311534831f5" {
		t.Errorf("JA3 = %q", got[0].JA3.Hash)
	}
	if got[0].JA4 != "t13d181100_85036bcba153_d41ae481755e" {
		t.Errorf("JA4 = %q", got[0].JA4)
	}
	want := time.Unix(wantSec, wantNanos).UTC()
	if !got[0].Timestamp.Equal(want) {
		t.Errorf("timestamp = %v, want %v", got[0].Timestamp, want)
	}
}

func TestFingerprintPcapIPv6Raw(t *testing.T) {
	hello := decodeFixture(t, pythonClientHelloHex)
	var src, dst [16]byte
	src[0], src[1] = 0x20, 0x02
	dst[0], dst[1] = 0x20, 0x03
	pkt := buildRawIPv6TCP(src, dst, 52000, 443, 42, hello)

	raw := buildClassicPcap(101, [][]byte{pkt}) // DLT_RAW
	got, err := FingerprintPcap(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("FingerprintPcap: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d fingerprints, want 1", len(got))
	}
	if got[0].JA4 != "t13d181100_85036bcba153_d41ae481755e" {
		t.Errorf("JA4 = %q", got[0].JA4)
	}
	if got[0].Src != "[2002::]:52000" {
		t.Errorf("Src = %q", got[0].Src)
	}
}

func TestFingerprintPcapErrors(t *testing.T) {
	if _, err := FingerprintPcap(bytes.NewReader([]byte("not a capture file"))); err == nil {
		t.Error("expected error for unknown format")
	}
	if _, err := FingerprintPcap(bytes.NewReader(nil)); err == nil {
		t.Error("expected error for empty input")
	}
	// Truncated classic pcap record.
	good := buildClassicPcap(1, [][]byte{buildEthernetIPv4TCP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 51000, 443, 1, []byte{1, 2, 3})})
	if _, err := FingerprintPcap(bytes.NewReader(good[:len(good)-2])); err == nil {
		t.Error("expected error for truncated packet")
	}
}

func appendU16(b []byte, bo binary.ByteOrder, v uint16) []byte {
	var tmp [2]byte
	bo.PutUint16(tmp[:], v)
	return append(b, tmp[:]...)
}

func appendU32(b []byte, bo binary.ByteOrder, v uint32) []byte {
	var tmp [4]byte
	bo.PutUint32(tmp[:], v)
	return append(b, tmp[:]...)
}

func pcapngBlock(bo binary.ByteOrder, blockType uint32, body []byte) []byte {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	total := uint32(12 + len(body))
	out := appendU32(nil, bo, blockType)
	out = appendU32(out, bo, total)
	out = append(out, body...)
	out = appendU32(out, bo, total)
	return out
}
