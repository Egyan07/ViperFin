package db

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

//go:embed ja3_signatures.json
var JA3Signatures []byte

// Signature represents a known JA3 fingerprint entry.
type Signature struct {
	Hash        string `json:"hash"`
	Label       string `json:"label"`
	Category    string `json:"category"`
	ThreatLevel string `json:"threat_level"`
	Notes       string `json:"notes"`
	Source      string `json:"source,omitempty"`
}

// ThreatLevel constants
const (
	ThreatBenign     = "benign"
	ThreatInfo       = "info"
	ThreatSuspicious = "suspicious"
	ThreatMalicious  = "malicious"
)

type sigDB struct {
	Signatures []Signature `json:"signatures"`
}

var db map[string]*Signature

func init() {
	if err := load(JA3Signatures); err != nil {
		panic(fmt.Sprintf("invalid JA3 signature database: %v", err))
	}
}

// LoadFile replaces the signature database with the JSON file at path.
func LoadFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := load(data); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func load(data []byte) error {
	var parsed sigDB
	if err := json.Unmarshal(data, &parsed); err != nil {
		return err
	}
	if err := validateSignatures(parsed.Signatures); err != nil {
		return err
	}
	next := make(map[string]*Signature, len(parsed.Signatures))
	for i := range parsed.Signatures {
		parsed.Signatures[i].Hash = strings.ToLower(parsed.Signatures[i].Hash)
		next[parsed.Signatures[i].Hash] = &parsed.Signatures[i]
	}
	db = next
	return nil
}

// validateSignatures rejects entries with a bad hash, duplicate hash, missing
// label or category, or an unknown threat level. It runs at load time so a
// broken embedded database fails fast instead of silently dropping entries.
func validateSignatures(sigs []Signature) error {
	seen := make(map[string]bool, len(sigs))
	for i, s := range sigs {
		if !isMD5Hex(s.Hash) {
			return fmt.Errorf("signature %d (%s): hash must be 32 lowercase hex chars", i, s.Label)
		}
		if seen[s.Hash] {
			return fmt.Errorf("signature %d (%s): duplicate hash %s", i, s.Label, s.Hash)
		}
		seen[s.Hash] = true
		if strings.TrimSpace(s.Label) == "" || strings.TrimSpace(s.Category) == "" {
			return fmt.Errorf("signature %d (%s): label and category are required", i, s.Hash)
		}
		switch s.ThreatLevel {
		case ThreatBenign, ThreatInfo, ThreatSuspicious, ThreatMalicious:
		default:
			return fmt.Errorf("signature %d (%s): invalid threat level %q", i, s.Hash, s.ThreatLevel)
		}
	}
	return nil
}

func isMD5Hex(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Lookup queries the local database for a known JA3 hash.
// Returns nil if not found.
func Lookup(hash string) *Signature {
	return db[strings.ToLower(hash)]
}

// All returns all signatures in the database, sorted by hash for stable output.
func All() []*Signature {
	result := make([]*Signature, 0, len(db))
	for _, sig := range db {
		result = append(result, sig)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Hash < result[j].Hash })
	return result
}

// Count returns the number of signatures in the database.
func Count() int {
	return len(db)
}

// ThreatColor returns an ANSI color code for a threat level string.
func ThreatColor(level string) string {
	switch level {
	case ThreatBenign:
		return "\033[32m" // green
	case ThreatInfo:
		return "\033[36m" // cyan
	case ThreatSuspicious:
		return "\033[33m" // yellow
	case ThreatMalicious:
		return "\033[31m" // red
	default:
		return "\033[37m" // white
	}
}

// ThreatIcon returns a visual indicator for terminal output.
func ThreatIcon(level string) string {
	switch level {
	case ThreatBenign:
		return "✓"
	case ThreatInfo:
		return "ℹ"
	case ThreatSuspicious:
		return "⚠"
	case ThreatMalicious:
		return "✗"
	default:
		return "?"
	}
}

const Reset = "\033[0m"
const Bold = "\033[1m"
