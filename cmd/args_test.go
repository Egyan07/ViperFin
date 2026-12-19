package cmd

import (
	"reflect"
	"testing"
)

func TestExtractPositional(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		value     map[string]bool
		wantFlags []string
		wantPos   []string
	}{
		{
			name:      "flags after target",
			args:      []string{"example.com:443", "--insecure", "--json"},
			wantFlags: []string{"--insecure", "--json"},
			wantPos:   []string{"example.com:443"},
		},
		{
			name:      "value flag before positional",
			args:      []string{"--list", "--threat", "malicious"},
			value:     map[string]bool{"threat": true},
			wantFlags: []string{"--list", "--threat", "malicious"},
		},
		{
			name:      "equals value and flag after hash",
			args:      []string{"abc123", "--threat=malicious", "--list"},
			value:     map[string]bool{"threat": true},
			wantFlags: []string{"--threat=malicious", "--list"},
			wantPos:   []string{"abc123"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			flags, pos := extractPositional(tc.args, tc.value)
			if !reflect.DeepEqual(flags, tc.wantFlags) {
				t.Errorf("flags = %v, want %v", flags, tc.wantFlags)
			}
			if !reflect.DeepEqual(pos, tc.wantPos) {
				t.Errorf("positional = %v, want %v", pos, tc.wantPos)
			}
		})
	}
}

func TestParseTarget(t *testing.T) {
	tests := []struct {
		target   string
		wantHost string
		wantPort int
		wantErr  bool
	}{
		{"example.com", "example.com", 443, false},
		{"example.com:8443", "example.com", 8443, false},
		{"[::1]:8443", "::1", 8443, false},
		{"2001:db8::1", "2001:db8::1", 443, false},
		{"example.com:99999", "", 0, true},
		{"example.com:abc", "", 0, true},
	}
	for _, tc := range tests {
		host, port, err := parseTarget(tc.target)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseTarget(%q) expected error", tc.target)
			}
			continue
		}
		if err != nil || host != tc.wantHost || port != tc.wantPort {
			t.Errorf("parseTarget(%q) = %q, %d, %v; want %q, %d", tc.target, host, port, err, tc.wantHost, tc.wantPort)
		}
	}
}
