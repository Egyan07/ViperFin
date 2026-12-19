package cmd

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/Egyan07/ViperFin/db"
	"github.com/Egyan07/ViperFin/report"
	tlspkg "github.com/Egyan07/ViperFin/tls"
)

// RunServer handles the `viperfin server` subcommand.
func RunServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	host := fs.String("host", "", "Interface address to bind (default all interfaces)")
	port := fs.Int("port", 4443, "Port to listen on")
	maxConns := fs.Int("max-conns", 256, "Maximum concurrent connections")
	timeout := fs.Duration("timeout", 15*time.Second, "Per-connection handshake timeout")
	dbPath := fs.String("db", "", "Load JA3 signatures from a JSON file instead of the built-in database")
	jsonOut := fs.Bool("json", false, "Output one JSON object per line (JSONL)")
	verbose := fs.Bool("verbose", false, "Show full cipher suite details per connection")

	fs.Usage = func() {
		fmt.Println("Usage: viperfin server [flags]")
		fmt.Println()
		fmt.Println("Listens for TLS connections and fingerprints each client.")
		fmt.Println("Uses an auto-generated self-signed certificate (no setup needed).")
		fmt.Println()
		fmt.Println("Flags:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  viperfin server --port 4443")
		fmt.Println("  viperfin server --host 127.0.0.1 --port 8443 --json")
		fmt.Println("  viperfin server --port 8443 --max-conns 500 --timeout 10s")
		fmt.Println()
		fmt.Println("Then connect a client to trigger fingerprinting:")
		fmt.Println("  curl -k https://localhost:4443")
		fmt.Println("  python -c \"import urllib.request; urllib.request.urlopen('https://localhost:4443')\"")
	}

	if err := fs.Parse(args); err != nil {
		fs.Usage()
		os.Exit(1)
	}
	loadDB(*dbPath)

	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	// Diagnostics go to stderr so --json keeps stdout machine-readable.
	fmt.Fprintf(os.Stderr, "[*] Starting JA3 fingerprinting server on %s\n", addr)
	fmt.Fprintf(os.Stderr, "[*] Database: %d known signatures loaded\n", db.Count())
	fmt.Fprintf(os.Stderr, "[*] Using auto-generated self-signed certificate\n")
	fmt.Fprintf(os.Stderr, "[*] Press Ctrl+C to stop\n")
	fmt.Fprintln(os.Stderr)

	results, stopCh, err := tlspkg.ServerMode(tlspkg.ServerOptions{
		Host:     *host,
		Port:     *port,
		MaxConns: *maxConns,
		Timeout:  *timeout,
		Verbose:  *verbose,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error starting server: %v\n", err)
		os.Exit(1)
	}

	// Handle Ctrl+C gracefully: stop accepting, drain results, then print the summary.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Print column headers
	if !*jsonOut {
		fmt.Printf("%-10s  %-22s  %-12s  %-34s  %s\n",
			"TIME", "REMOTE ADDR", "THREAT", "JA3 HASH", "IDENTIFIED AS")
		fmt.Println("─────────────────────────────────────────────────────────────────────────────────────")
	}

	stats := struct {
		total      int
		benign     int
		suspicious int
		malicious  int
		unknown    int
	}{}

	var stopped bool
	for {
		select {
		case <-sigCh:
			if stopped {
				continue
			}
			stopped = true
			signal.Stop(sigCh)
			sigCh = nil
			close(stopCh)
			fmt.Fprintln(os.Stderr)

		case conn, ok := <-results:
			if !ok {
				if stopped {
					statsOut := io.Writer(os.Stdout)
					if *jsonOut {
						statsOut = os.Stderr
					}
					printServerStats(statsOut, stats.total, stats.benign, stats.suspicious, stats.malicious, stats.unknown)
				}
				return
			}

			stats.total++
			var sig *db.Signature
			if conn.JA3 != nil {
				sig = db.Lookup(conn.JA3.Hash)
			}

			if sig != nil {
				switch sig.ThreatLevel {
				case db.ThreatBenign:
					stats.benign++
				case db.ThreatInfo:
					stats.unknown++ // info-level treated as unknown in summary
				case db.ThreatSuspicious:
					stats.suspicious++
				case db.ThreatMalicious:
					stats.malicious++
				default:
					stats.unknown++
				}
			} else {
				stats.unknown++
			}

			if *jsonOut {
				type jsonEvent struct {
					Time       string        `json:"timestamp"`
					RemoteAddr string        `json:"remote_addr"`
					JA3Hash    string        `json:"ja3_hash,omitempty"`
					JA3Raw     string        `json:"ja3_raw,omitempty"`
					JA4        string        `json:"ja4,omitempty"`
					SNI        string        `json:"sni,omitempty"`
					Match      *db.Signature `json:"signature_match"`
					Error      string        `json:"error,omitempty"`
				}
				event := jsonEvent{
					Time:       conn.Timestamp.Format(time.RFC3339),
					RemoteAddr: conn.RemoteAddr,
					JA4:        conn.JA4,
					Match:      sig,
				}
				if conn.JA3 != nil {
					event.JA3Hash = conn.JA3.Hash
					event.JA3Raw = conn.JA3.RawString
				}
				if conn.ClientHello != nil {
					event.SNI = conn.ClientHello.ServerName
				}
				if conn.Error != nil {
					event.Error = conn.Error.Error()
				}
				report.PrintJSONLine(event)
			} else {
				report.PrintServerEvent(conn, sig)
			}
		}
	}
}

func printServerStats(w io.Writer, total, benign, suspicious, malicious, unknown int) {
	fmt.Fprintln(w, "─────────────────────────────────────────────────────────")
	fmt.Fprintf(w, "  Session Summary: %d connections\n", total)
	fmt.Fprintf(w, "  \033[32m✓ Benign:      %d\033[0m\n", benign)
	fmt.Fprintf(w, "  \033[36mℹ Unknown:     %d\033[0m\n", unknown)
	fmt.Fprintf(w, "  \033[33m⚠ Suspicious:  %d\033[0m\n", suspicious)
	fmt.Fprintf(w, "  \033[31m✗ Malicious:   %d\033[0m\n", malicious)
	fmt.Fprintln(w, "─────────────────────────────────────────────────────────")
}
