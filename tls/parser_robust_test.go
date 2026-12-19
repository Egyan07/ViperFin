package tls

import (
	"bytes"
	"testing"
)

// buildServerHello builds a raw TLS record carrying a ServerHello with two extensions.
func buildServerHello() []byte {
	body := []byte{0x03, 0x03} // version TLS 1.2
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)       // session ID length 0
	body = append(body, 0xC0, 0x2B) // cipher suite
	body = append(body, 0x00)       // compression method
	ext := []byte{
		0x00, 0x00, 0x00, 0x00, // server_name, empty
		0xFF, 0x01, 0x00, 0x01, 0x00, // renegotiation_info, 1 byte
	}
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	hs := []byte{0x02, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

// wrapRecords wraps a handshake message in TLS records of at most chunk bytes.
func wrapRecords(hs []byte, chunk int) []byte {
	var out []byte
	for len(hs) > 0 {
		n := chunk
		if n > len(hs) {
			n = len(hs)
		}
		out = append(out, 0x16, 0x03, 0x01, byte(n>>8), byte(n))
		out = append(out, hs[:n]...)
		hs = hs[n:]
	}
	return out
}

func TestParseServerHello_Basic(t *testing.T) {
	hello, err := ParseServerHello(buildServerHello())
	if err != nil {
		t.Fatalf("ParseServerHello failed: %v", err)
	}
	if hello.Version != 0x0303 {
		t.Errorf("expected version 0x0303, got 0x%04X", hello.Version)
	}
	if hello.CipherSuite != 0xC02B {
		t.Errorf("expected cipher 0xC02B, got 0x%04X", hello.CipherSuite)
	}
	if len(hello.Extensions) != 2 || hello.Extensions[0] != 0 || hello.Extensions[1] != 0xFF01 {
		t.Errorf("unexpected extensions: %v", hello.Extensions)
	}
}

func TestParseServerHello_MalformedNoPanic(t *testing.T) {
	valid := buildServerHello()
	for i := 0; i < len(valid); i++ {
		if _, err := ParseServerHello(valid[:i]); err == nil {
			t.Errorf("prefix of %d bytes accepted, want error", i)
		}
	}
	// Flipping random bytes must not panic either.
	for i := 9; i < len(valid); i++ {
		mut := bytes.Clone(valid)
		mut[i] ^= 0xFF
		ParseServerHello(mut)
	}
}

func TestParseClientHello_MalformedNoPanic(t *testing.T) {
	valid := buildClientHello(0x0303, []uint16{0xC02B, 0xC02F})
	for i := 0; i < len(valid); i++ {
		if _, err := ParseClientHello(valid[:i]); err == nil {
			t.Errorf("prefix of %d bytes accepted, want error", i)
		}
	}
	for i := 5; i < len(valid); i++ {
		mut := bytes.Clone(valid)
		mut[i] ^= 0xFF
		ParseClientHello(mut)
	}
}

func TestParseClientHello_FragmentedRecords(t *testing.T) {
	valid := buildClientHello(0x0303, []uint16{0xC02B, 0xC02F})
	hs := valid[5:]
	whole, err := ParseClientHello(valid)
	if err != nil {
		t.Fatalf("parse whole: %v", err)
	}
	// Split the handshake across 10-byte records.
	frag, err := ParseClientHello(wrapRecords(hs, 10))
	if err != nil {
		t.Fatalf("parse fragmented: %v", err)
	}
	if frag.Version != whole.Version || len(frag.CipherSuites) != len(whole.CipherSuites) {
		t.Errorf("fragmented parse differs: %+v vs %+v", frag, whole)
	}
}

func FuzzParseClientHello(f *testing.F) {
	f.Add(buildClientHello(0x0303, []uint16{0xC02B}))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		hello, err := ParseClientHello(data)
		if err == nil && hello != nil {
			Compute(hello)
			ComputeJA4(hello)
		}
	})
}

func FuzzParseServerHello(f *testing.F) {
	f.Add(buildServerHello())
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		hello, err := ParseServerHello(data)
		if err == nil && hello != nil {
			ComputeJA3S(hello)
		}
	})
}
