package tls

import (
	"strings"
	"testing"
)

func u16be(v uint16) []byte { return []byte{byte(v >> 8), byte(v)} }

func extEntry(typ uint16, data []byte) []byte {
	out := append(u16be(typ), u16be(uint16(len(data)))...)
	return append(out, data...)
}

func buildClientHelloFull(version uint16, ciphers []uint16, exts []byte) []byte {
	var cs []byte
	for _, c := range ciphers {
		cs = append(cs, u16be(c)...)
	}
	body := u16be(version)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, u16be(uint16(len(cs)))...)
	body = append(body, cs...)
	body = append(body, 0x01, 0x00)
	body = append(body, u16be(uint16(len(exts)))...)
	body = append(body, exts...)

	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// TestJA4SpecExample parses a ClientHello built from the worked example in the
// JA4 spec and checks the full fingerprint, including both hashes.
func TestJA4SpecExample(t *testing.T) {
	ciphers := []uint16{
		0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
		0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
	}

	sni := append(u16be(uint16(1+2+len("example.com"))), 0x00)
	sni = append(sni, u16be(uint16(len("example.com")))...)
	sni = append(sni, []byte("example.com")...)

	alpn := append(u16be(3), 0x02, 'h', '2')

	sigs := []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	sigData := u16be(uint16(len(sigs) * 2))
	for _, s := range sigs {
		sigData = append(sigData, u16be(s)...)
	}

	vers := []byte{0x04, 0x03, 0x04, 0x03, 0x03}

	var exts []byte
	for _, typ := range []uint16{
		0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d,
		0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
	} {
		switch typ {
		case 0x0000:
			exts = append(exts, extEntry(typ, sni)...)
		case 0x0010:
			exts = append(exts, extEntry(typ, alpn)...)
		case 0x000d:
			exts = append(exts, extEntry(typ, sigData)...)
		case 0x002b:
			exts = append(exts, extEntry(typ, vers)...)
		default:
			exts = append(exts, extEntry(typ, nil)...)
		}
	}

	raw := buildClientHelloFull(0x0303, ciphers, exts)
	hello, err := ParseClientHello(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if hello.ServerName != "example.com" {
		t.Errorf("SNI = %q", hello.ServerName)
	}
	if string(hello.ALPN) != "h2" {
		t.Errorf("ALPN = %q", hello.ALPN)
	}
	if len(hello.SupportedVersions) != 2 || hello.SupportedVersions[0] != 0x0304 {
		t.Errorf("SupportedVersions = %v", hello.SupportedVersions)
	}
	if len(hello.SignatureAlgorithms) != len(sigs) {
		t.Errorf("SignatureAlgorithms = %v", hello.SignatureAlgorithms)
	}

	got := ComputeJA4(hello)
	want := "t13d1516h2_8daaf6152771_e5627efa2ab1"
	if got != want {
		t.Errorf("JA4 = %q, want %q", got, want)
	}
}

func TestJA4SpecHashes(t *testing.T) {
	if h := sha256Hex12("002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9"); h != "8daaf6152771" {
		t.Errorf("cipher hash = %s, want 8daaf6152771", h)
	}
	if h := sha256Hex12("0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"); h != "e5627efa2ab1" {
		t.Errorf("extension hash = %s, want e5627efa2ab1", h)
	}
	if h := sha256Hex12("0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01"); h != "6d807ffa2a79" {
		t.Errorf("extension hash without sig algs = %s, want 6d807ffa2a79", h)
	}
}

func TestJA4ALPNCode(t *testing.T) {
	tests := []struct {
		alpn []byte
		want string
	}{
		{nil, "00"},
		{[]byte("h2"), "h2"},
		{[]byte("http/1.1"), "h1"},
		{[]byte("x"), "xx"},
		{[]byte{0xAB}, "ab"},
		{[]byte{0xAB, 0xCD}, "ad"},
		{[]byte{0x20, 0x61}, "21"},
		{[]byte{0x30, 0xAB}, "3b"},
		{[]byte{0x30, 0x31, 0xAB, 0xCD}, "3d"},
	}
	for _, tc := range tests {
		if got := alpnCode(tc.alpn); got != tc.want {
			t.Errorf("alpnCode(%x) = %q, want %q", tc.alpn, got, tc.want)
		}
	}
}

func TestJA4MinimalAndGREASE(t *testing.T) {
	base := &ClientHello{
		Version:             0x0303,
		CipherSuites:        []uint16{0xC02B},
		Extensions:          []uint16{0x000D},
		SignatureAlgorithms: []uint16{0x0403},
	}
	withGrease := &ClientHello{
		Version:             0x0303,
		CipherSuites:        []uint16{0x0a0a, 0xC02B, 0x2a2a},
		Extensions:          []uint16{0x1a1a, 0x000D, 0x3a3a},
		SignatureAlgorithms: []uint16{0x4a4a, 0x0403, 0x5a5a},
	}

	want := ComputeJA4(base)
	if got := ComputeJA4(withGrease); got != want {
		t.Errorf("GREASE changed JA4: %q vs %q", got, want)
	}

	parts := strings.Split(want, "_")
	if len(parts) != 3 {
		t.Fatalf("JA4 = %q, want 3 parts", want)
	}
	if parts[0] != "t12i010100" {
		t.Errorf("JA4_a = %q, want t12i010100", parts[0])
	}
	if parts[1] != sha256Hex12("c02b") {
		t.Errorf("JA4_b = %q, want %q", parts[1], sha256Hex12("c02b"))
	}
	if parts[2] != sha256Hex12("000d_0403") {
		t.Errorf("JA4_c = %q, want %q", parts[2], sha256Hex12("000d_0403"))
	}

	noExt := &ClientHello{Version: 0x0304, CipherSuites: []uint16{0x1301}}
	parts = strings.Split(ComputeJA4(noExt), "_")
	if len(parts) != 3 || parts[0] != "t13i010000" || parts[2] != "000000000000" {
		t.Errorf("no-extension JA4 = %v", parts)
	}
}
