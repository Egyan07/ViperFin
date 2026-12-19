package db

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCountNonZero(t *testing.T) {
	n := Count()
	if n == 0 {
		t.Error("expected at least one signature in database, got 0")
	}
}

func TestLookupKnownHash(t *testing.T) {
	// Cobalt Strike default beacon — must be in the database
	sig := Lookup("6bea65232d17d4884c427918d6c3abf0")
	if sig == nil {
		t.Fatal("expected to find Cobalt Strike hash, got nil")
	}
	if sig.ThreatLevel != ThreatMalicious {
		t.Errorf("expected threat_level malicious, got %s", sig.ThreatLevel)
	}
}

func TestLookupCaseInsensitive(t *testing.T) {
	lower := Lookup("6bea65232d17d4884c427918d6c3abf0")
	upper := Lookup("6BEA65232D17D4884C427918D6C3ABF0")
	mixed := Lookup("6Bea65232d17D4884c427918D6c3abf0")
	if lower == nil || upper == nil || mixed == nil {
		t.Error("Lookup must be case-insensitive")
	}
	if lower != upper || lower != mixed {
		t.Error("expected same result regardless of case")
	}
}

func TestLookupUnknown(t *testing.T) {
	sig := Lookup("00000000000000000000000000000000")
	if sig != nil {
		t.Errorf("expected nil for unknown hash, got %+v", sig)
	}
}

func TestAllReturnsAllSignatures(t *testing.T) {
	all := All()
	if len(all) != Count() {
		t.Errorf("All() returned %d entries, Count() says %d", len(all), Count())
	}
	for _, sig := range all {
		if sig == nil {
			t.Error("All() returned a nil signature pointer")
		}
	}
}

func TestThreatColor(t *testing.T) {
	tests := []struct {
		level string
		want  string
	}{
		{ThreatBenign, "\033[32m"},
		{ThreatInfo, "\033[36m"},
		{ThreatSuspicious, "\033[33m"},
		{ThreatMalicious, "\033[31m"},
		{"unknown_level", "\033[37m"},
	}
	for _, tc := range tests {
		got := ThreatColor(tc.level)
		if got != tc.want {
			t.Errorf("ThreatColor(%q) = %q, want %q", tc.level, got, tc.want)
		}
	}
}

func TestEmbeddedSignaturesValid(t *testing.T) {
	var parsed sigDB
	if err := json.Unmarshal(JA3Signatures, &parsed); err != nil {
		t.Fatalf("unmarshal embedded database: %v", err)
	}
	if err := validateSignatures(parsed.Signatures); err != nil {
		t.Errorf("embedded database invalid: %v", err)
	}
	if len(parsed.Signatures) != Count() {
		t.Errorf("embedded count %d != loaded count %d", len(parsed.Signatures), Count())
	}
}

func TestValidateSignatures(t *testing.T) {
	valid := Signature{
		Hash:        "6bea65232d17d4884c427918d6c3abf0",
		Label:       "Test",
		Category:    "test",
		ThreatLevel: ThreatMalicious,
	}

	if err := validateSignatures([]Signature{valid}); err != nil {
		t.Errorf("valid signature rejected: %v", err)
	}

	bad := map[string]func(s *Signature){
		"short hash":       func(s *Signature) { s.Hash = "abc" },
		"uppercase hash":   func(s *Signature) { s.Hash = "6BEA65232D17D4884C427918D6C3ABF0" },
		"non-hex hash":     func(s *Signature) { s.Hash = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz" },
		"empty label":      func(s *Signature) { s.Label = "  " },
		"empty category":   func(s *Signature) { s.Category = "" },
		"bad threat level": func(s *Signature) { s.ThreatLevel = "critical" },
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			copy := valid
			mutate(&copy)
			if err := validateSignatures([]Signature{copy}); err == nil {
				t.Error("expected error, got nil")
			}
		})
	}

	t.Run("duplicate hash", func(t *testing.T) {
		if err := validateSignatures([]Signature{valid, valid}); err == nil {
			t.Error("expected error for duplicate hash, got nil")
		}
	})
}

func TestLoadFile(t *testing.T) {
	t.Cleanup(func() {
		if err := load(JA3Signatures); err != nil {
			t.Fatalf("restore embedded db: %v", err)
		}
	})
	dir := t.TempDir()
	path := filepath.Join(dir, "db.json")
	content := `{"signatures":[{"hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","label":"Custom","category":"test","threat_level":"suspicious","source":"https://example.com"}]}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := LoadFile(path); err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if Count() != 1 {
		t.Errorf("Count = %d, want 1", Count())
	}
	sig := Lookup("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if sig == nil || sig.Source != "https://example.com" {
		t.Errorf("unexpected lookup result: %+v", sig)
	}

	// A bad file must fail and leave the current database untouched.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"signatures":[{"hash":"short"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := LoadFile(bad); err == nil {
		t.Error("expected error for invalid database")
	}
	if Count() != 1 {
		t.Errorf("database changed after failed load: Count = %d", Count())
	}
	if err := LoadFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("expected error for missing file")
	}
}

func TestAllIsSorted(t *testing.T) {
	all := All()
	for i := 1; i < len(all); i++ {
		if all[i-1].Hash > all[i].Hash {
			t.Errorf("All() not sorted at %d: %s > %s", i, all[i-1].Hash, all[i].Hash)
		}
	}
}

func TestThreatIcon(t *testing.T) {
	if ThreatIcon(ThreatBenign) != "✓" {
		t.Error("expected ✓ for benign")
	}
	if ThreatIcon(ThreatMalicious) != "✗" {
		t.Error("expected ✗ for malicious")
	}
	if ThreatIcon("bogus") != "?" {
		t.Error("expected ? for unknown level")
	}
}
