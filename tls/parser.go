package tls

import (
	"encoding/binary"
	"fmt"
)

// handshakeMessage extracts the first TLS handshake message from one or more
// TLS records and returns it without the record headers.
// A single handshake message can span several records, so the payloads are
// joined until the message length declared in the handshake header is reached.
func handshakeMessage(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("data too short for TLS record header")
	}
	if data[0] != 0x16 {
		return nil, fmt.Errorf("not a TLS handshake record (content type: 0x%02X)", data[0])
	}

	var msg []byte
	for len(data) >= 5 && data[0] == 0x16 {
		recLen := int(binary.BigEndian.Uint16(data[3:5]))
		if 5+recLen > len(data) {
			return nil, fmt.Errorf("truncated TLS record: need %d bytes, have %d", 5+recLen, len(data))
		}
		msg = append(msg, data[5:5+recLen]...)
		data = data[5+recLen:]

		if len(msg) >= 4 {
			need := 4 + ((int(msg[1]) << 16) | (int(msg[2]) << 8) | int(msg[3]))
			if len(msg) >= need {
				return msg[:need], nil
			}
		}
	}

	if len(msg) == 0 {
		return nil, fmt.Errorf("no handshake data after record header")
	}
	return nil, fmt.Errorf("truncated TLS handshake message: need more than %d bytes", len(msg))
}

// ParseClientHello parses raw bytes from the TLS record layer into a ClientHello struct.
//
// TLS Record structure:
//
//	Byte 0:     Content Type (0x16 = Handshake)
//	Bytes 1-2:  Legacy Record Version (e.g. 0x0301 = TLS 1.0)
//	Bytes 3-4:  Length
//	Byte 5:     Handshake Type (0x01 = ClientHello)
//	Bytes 6-8:  Handshake Length (3 bytes, big-endian)
//	Bytes 9-10: Client Version
//	Bytes 11-42: Random (32 bytes)
//	Byte 43:    Session ID Length
//	...         Session ID
//	...         Cipher Suites Length (2 bytes)
//	...         Cipher Suites
//	...         Compression Methods Length (1 byte)
//	...         Compression Methods
//	...         Extensions Length (2 bytes)
//	...         Extensions
func ParseClientHello(data []byte) (*ClientHello, error) {
	msg, err := handshakeMessage(data)
	if err != nil {
		return nil, err
	}
	if msg[0] != 0x01 {
		return nil, fmt.Errorf("not a ClientHello (handshake type: 0x%02X)", msg[0])
	}

	body := msg[4:]
	pos := 0
	hello := &ClientHello{RawBytes: data}

	// Client Version (2 bytes)
	if pos+2 > len(body) {
		return nil, fmt.Errorf("truncated client version")
	}
	hello.Version = binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 2

	// Random (32 bytes) — skip
	if pos+32 > len(body) {
		return nil, fmt.Errorf("truncated random")
	}
	pos += 32

	// Session ID Length (1 byte) + Session ID
	if pos >= len(body) {
		return nil, fmt.Errorf("truncated session ID length")
	}
	sessionIDLen := int(body[pos])
	pos++
	if pos+sessionIDLen > len(body) {
		return nil, fmt.Errorf("truncated session ID")
	}
	pos += sessionIDLen

	// Cipher Suites Length (2 bytes)
	if pos+2 > len(body) {
		return nil, fmt.Errorf("truncated cipher suites length")
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2

	// Cipher Suites (2 bytes each)
	if pos+cipherSuitesLen > len(body) {
		return nil, fmt.Errorf("truncated cipher suites")
	}
	hello.CipherSuites = make([]uint16, 0, cipherSuitesLen/2)
	for i := 0; i+2 <= cipherSuitesLen; i += 2 {
		hello.CipherSuites = append(hello.CipherSuites, binary.BigEndian.Uint16(body[pos+i:pos+i+2]))
	}
	pos += cipherSuitesLen

	// Compression Methods Length (1 byte) + Methods
	if pos >= len(body) {
		return nil, fmt.Errorf("truncated compression methods length")
	}
	compressionLen := int(body[pos])
	pos++
	if pos+compressionLen > len(body) {
		return nil, fmt.Errorf("truncated compression methods")
	}
	pos += compressionLen

	// Extensions (optional — TLS 1.3 always has them, older may not)
	if pos+2 > len(body) {
		return hello, nil
	}

	extensionsLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2

	if pos+extensionsLen > len(body) {
		return nil, fmt.Errorf("truncated extensions block")
	}

	// Parse each extension
	extEnd := pos + extensionsLen
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4

		if pos+extLen > extEnd {
			return nil, fmt.Errorf("truncated extension %d", extType)
		}

		extData := body[pos : pos+extLen]
		hello.Extensions = append(hello.Extensions, extType)

		switch extType {
		case 0x0000: // server_name
			hello.ServerName = parseServerName(extData)

		case 0x000A: // supported_groups (elliptic curves)
			hello.EllipticCurves = parseUint16List(extData)

		case 0x000B: // ec_point_formats
			hello.EllipticCurvesPF = parsePointFormats(extData)

		case 0x000D: // signature_algorithms
			hello.SignatureAlgorithms = parseUint16List(extData)

		case 0x0010: // application_layer_protocol_negotiation
			hello.ALPN = parseFirstALPN(extData)

		case 0x002B: // supported_versions
			hello.SupportedVersions = parseSupportedVersions(extData)
		}

		pos += extLen
	}

	return hello, nil
}

// ParseServerHello parses a ServerHello message for JA3S computation.
func ParseServerHello(data []byte) (*ServerHello, error) {
	msg, err := handshakeMessage(data)
	if err != nil {
		return nil, err
	}
	if msg[0] != 0x02 {
		return nil, fmt.Errorf("not a ServerHello (type: 0x%02X)", msg[0])
	}

	body := msg[4:]
	// version (2) + random (32) + session ID length (1)
	if len(body) < 2+32+1 {
		return nil, fmt.Errorf("truncated ServerHello")
	}

	hello := &ServerHello{}
	hello.Version = binary.BigEndian.Uint16(body[0:2])

	pos := 2 + 32
	sessionIDLen := int(body[pos])
	pos++
	if pos+sessionIDLen > len(body) {
		return nil, fmt.Errorf("truncated session ID")
	}
	pos += sessionIDLen

	// Cipher Suite (2 bytes) + Compression Method (1 byte)
	if pos+3 > len(body) {
		return nil, fmt.Errorf("truncated ServerHello body")
	}
	hello.CipherSuite = binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 3

	// Extensions (optional)
	if pos+2 > len(body) {
		return hello, nil
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extLen > len(body) {
		return nil, fmt.Errorf("truncated ServerHello extensions")
	}

	extEnd := pos + extLen
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		thisExtLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+thisExtLen > extEnd {
			return nil, fmt.Errorf("truncated ServerHello extension %d", extType)
		}
		hello.Extensions = append(hello.Extensions, extType)
		pos += thisExtLen
	}

	return hello, nil
}

// --- Extension parsers ---

func parseServerName(data []byte) string {
	if len(data) < 5 {
		return ""
	}
	// Server Name List Length (2 bytes), then entries
	pos := 2
	for pos+3 <= len(data) {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if nameType == 0x00 && pos+nameLen <= len(data) { // host_name
			return string(data[pos : pos+nameLen])
		}
		pos += nameLen
	}
	return ""
}

// parseUint16List reads a 2-byte length followed by uint16 values.
// Used by supported_groups and signature_algorithms, which share this layout.
func parseUint16List(data []byte) []uint16 {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	values := make([]uint16, 0, listLen/2)
	for i := 2; i+2 <= 2+listLen && i+2 <= len(data); i += 2 {
		values = append(values, binary.BigEndian.Uint16(data[i:i+2]))
	}
	return values
}

// parseSupportedVersions reads the ClientHello supported_versions layout:
// a 1-byte length followed by uint16 versions.
func parseSupportedVersions(data []byte) []uint16 {
	if len(data) < 1 {
		return nil
	}
	listLen := int(data[0])
	versions := make([]uint16, 0, listLen/2)
	for i := 1; i+2 <= 1+listLen && i+2 <= len(data); i += 2 {
		versions = append(versions, binary.BigEndian.Uint16(data[i:i+2]))
	}
	return versions
}

// parseFirstALPN returns the first ALPN protocol name from the extension data.
func parseFirstALPN(data []byte) []byte {
	if len(data) < 3 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	end := 2 + listLen
	if end > len(data) {
		end = len(data)
	}
	nameLen := int(data[2])
	if 3+nameLen > end {
		return nil
	}
	return append([]byte(nil), data[3:3+nameLen]...)
}

func parsePointFormats(data []byte) []uint8 {
	if len(data) < 1 {
		return nil
	}
	listLen := int(data[0])
	formats := make([]uint8, 0, listLen)
	for i := 1; i <= listLen && i < len(data); i++ {
		formats = append(formats, data[i])
	}
	return formats
}
