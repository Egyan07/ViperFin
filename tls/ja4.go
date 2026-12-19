package tls

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// ComputeJA4 builds the JA4 TLS client fingerprint from a parsed ClientHello.
// Format: {proto}{version}{sni}{cipher_count}{extension_count}{alpn}_{cipher_hash}_{ext_hash}
// Spec: https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
// GREASE values are ignored everywhere.
func ComputeJA4(hello *ClientHello) string {
	if hello == nil {
		return ""
	}

	ciphers := filterGREASEU16(hello.CipherSuites)
	exts := filterGREASEU16(hello.Extensions)

	// Version: highest supported_versions value if present, else the ClientHello version.
	version := hello.Version
	var highest uint16
	for _, v := range hello.SupportedVersions {
		if greaseValues[v] {
			continue
		}
		if v > highest {
			highest = v
		}
	}
	if highest != 0 {
		version = highest
	}

	sni := "i"
	for _, e := range exts {
		if e == 0x0000 {
			sni = "d"
			break
		}
	}

	a := "t" + ja4Version(version) + sni + twoDigit(len(ciphers)) + twoDigit(len(exts)) + alpnCode(hello.ALPN)

	// Cipher hash: ciphers sorted in hex order, 4 hex chars, comma-separated.
	b := "000000000000"
	if len(ciphers) > 0 {
		sorted := append([]uint16(nil), ciphers...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		b = sha256Hex12(hexList(sorted))
	}

	// Extension hash: extensions without SNI and ALPN, sorted; then the
	// signature algorithms in wire order after an underscore.
	var extForHash []uint16
	for _, e := range exts {
		if e == 0x0000 || e == 0x0010 {
			continue
		}
		extForHash = append(extForHash, e)
	}
	sort.Slice(extForHash, func(i, j int) bool { return extForHash[i] < extForHash[j] })
	c := "000000000000"
	if len(extForHash) > 0 {
		input := hexList(extForHash)
		if sigs := filterGREASEU16(hello.SignatureAlgorithms); len(sigs) > 0 {
			input += "_" + hexList(sigs)
		}
		c = sha256Hex12(input)
	}

	return a + "_" + b + "_" + c
}

func ja4Version(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

func twoDigit(n int) string {
	if n > 99 {
		n = 99
	}
	return fmt.Sprintf("%02d", n)
}

// alpnCode is the first and last alphanumeric character of the first ALPN
// value, or "00" when absent. Non-alphanumeric ends fall back to the first
// and last characters of the value's hex form, as the JA4 spec requires.
func alpnCode(alpn []byte) string {
	if len(alpn) == 0 {
		return "00"
	}
	first, last := alpn[0], alpn[len(alpn)-1]
	if isASCIIAlnum(first) && isASCIIAlnum(last) {
		return string([]byte{first, last})
	}
	h := hex.EncodeToString(alpn)
	return string([]byte{h[0], h[len(h)-1]})
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func hexList(vals []uint16) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = fmt.Sprintf("%04x", v)
	}
	return strings.Join(parts, ",")
}

func sha256Hex12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}
