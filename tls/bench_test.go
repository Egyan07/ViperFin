package tls

import (
	"encoding/hex"
	"strings"
	"testing"
)

func benchCurlHello(b *testing.B) []byte {
	b.Helper()
	raw, err := hex.DecodeString(strings.TrimSpace(curlClientHelloHex))
	if err != nil {
		b.Fatal(err)
	}
	return raw
}

func BenchmarkParseClientHello(b *testing.B) {
	raw := benchCurlHello(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseClientHello(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkComputeJA3(b *testing.B) {
	hello, err := ParseClientHello(benchCurlHello(b))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Compute(hello)
	}
}

func BenchmarkComputeJA4(b *testing.B) {
	hello, err := ParseClientHello(benchCurlHello(b))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ComputeJA4(hello)
	}
}

func BenchmarkParseServerHello(b *testing.B) {
	raw := buildServerHello()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseServerHello(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkComputeJA3S(b *testing.B) {
	hello, err := ParseServerHello(buildServerHello())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ComputeJA3S(hello)
	}
}
