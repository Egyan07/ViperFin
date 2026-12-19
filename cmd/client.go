package cmd

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"

	"github.com/Egyan07/ViperFin/db"
	"github.com/Egyan07/ViperFin/report"
	tlspkg "github.com/Egyan07/ViperFin/tls"
)

// RunClient handles the `viperfin client <host:port>` subcommand.
func RunClient(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "Output as JSON")
	verbose := fs.Bool("verbose", false, "Show cipher suites, extensions, and curves in detail")
	insecure := fs.Bool("insecure", false, "Skip TLS certificate verification")
	dbPath := fs.String("db", "", "Load JA3 signatures from a JSON file instead of the built-in database")

	fs.Usage = func() {
		fmt.Println("Usage: viperfin client <host:port> [flags]")
		fmt.Println()
		fmt.Println("Flags:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  viperfin client google.com:443")
		fmt.Println("  viperfin client example.com:443 --verbose")
		fmt.Println("  viperfin client 10.0.0.1:8443 --insecure --json")
	}

	flagArgs, positional := extractPositional(args, map[string]bool{"db": true})
	if err := fs.Parse(flagArgs); err != nil || len(positional) < 1 {
		fs.Usage()
		os.Exit(1)
	}
	loadDB(*dbPath)

	target := positional[0]
	host, port, err := parseTarget(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Diagnostics go to stderr so --json keeps stdout machine-readable.
	fmt.Fprintf(os.Stderr, "[*] Target:  %s\n", target)
	fmt.Fprintf(os.Stderr, "[*] Database: %d known signatures loaded\n", db.Count())
	// FIX: print a visible warning when certificate verification is disabled
	// so the user cannot silently miss a cert mismatch that may itself be an
	// indicator of compromise (e.g. MITM, expired cert on a monitored target).
	if *insecure {
		fmt.Fprintf(os.Stderr, "[!] Warning: TLS certificate verification is DISABLED (--insecure)\n")
	}

	result, err := tlspkg.ConnectAndCapture(host, port, *verbose, *insecure)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	var sig *db.Signature
	if result.ClientJA3 != nil {
		sig = db.Lookup(result.ClientJA3.Hash)
	}
	exitCode := 0
	if result.HandshakeError != nil {
		exitCode = 1
	}

	if *jsonOut {
		type jsonResult struct {
			Target         string        `json:"target"`
			JA3Hash        string        `json:"ja3_hash"`
			JA3Raw         string        `json:"ja3_raw_string"`
			JA4            string        `json:"ja4,omitempty"`
			JA3SHash       string        `json:"ja3s_hash,omitempty"`
			TLSVersion     string        `json:"tls_version_negotiated,omitempty"`
			CertCN         string        `json:"cert_subject,omitempty"`
			HandshakeError string        `json:"handshake_error,omitempty"`
			Match          *db.Signature `json:"signature_match"`
		}
		out := jsonResult{Target: result.Target}
		if result.ClientJA3 != nil {
			out.JA3Hash = result.ClientJA3.Hash
			out.JA3Raw = result.ClientJA3.RawString
		}
		out.JA4 = result.ClientJA4
		if result.ServerJA3S != nil {
			out.JA3SHash = result.ServerJA3S.Hash
		}
		if result.TLSVersion != 0 {
			out.TLSVersion = tlspkg.TLSVersionName(result.TLSVersion)
		}
		out.CertCN = result.CertSubject
		if result.HandshakeError != nil {
			out.HandshakeError = result.HandshakeError.Error()
		}
		out.Match = sig
		report.PrintJSON(out)
		if exitCode != 0 {
			os.Exit(exitCode)
		}
		return
	}

	report.PrintClientResult(result, sig, *verbose)
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

// parseTarget splits a host:port string, defaulting port to 443.
// A bare hostname or a bare IPv6 literal gets the default port.
func parseTarget(target string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return target, 443, nil
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}

	return host, port, nil
}
