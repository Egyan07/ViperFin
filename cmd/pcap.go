package cmd

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Egyan07/ViperFin/db"
	"github.com/Egyan07/ViperFin/report"
	tlspkg "github.com/Egyan07/ViperFin/tls"
)

// RunPcap handles the `viperfin pcap <file>` subcommand.
func RunPcap(args []string) {
	fs := flag.NewFlagSet("pcap", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "Output one JSON object per fingerprint (JSONL)")
	dbPath := fs.String("db", "", "Load JA3 signatures from a JSON file instead of the built-in database")

	fs.Usage = func() {
		fmt.Println("Usage: viperfin pcap <file> [flags]")
		fmt.Println()
		fmt.Println("Flags:")
		fs.PrintDefaults()
		fmt.Println()
		fmt.Println("Reads a saved classic pcap or pcapng capture and fingerprints every")
		fmt.Println("TLS ClientHello in it. No traffic is sent.")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  viperfin pcap capture.pcap")
		fmt.Println("  viperfin pcap capture.pcapng --json > fingerprints.jsonl")
	}

	flagArgs, positional := extractPositional(args, map[string]bool{"db": true})
	if err := fs.Parse(flagArgs); err != nil || len(positional) != 1 {
		fs.Usage()
		os.Exit(1)
	}
	loadDB(*dbPath)

	path := positional[0]
	fmt.Fprintf(os.Stderr, "[*] Capture: %s\n", path)
	fmt.Fprintf(os.Stderr, "[*] Database: %d known signatures loaded\n", db.Count())

	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	results, err := tlspkg.FingerprintPcap(f)
	f.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Fprintf(os.Stderr, "[*] Fingerprints found: %d\n", len(results))

	if *jsonOut {
		for _, fp := range results {
			type jsonPcapResult struct {
				Timestamp  string        `json:"timestamp,omitempty"`
				Src        string        `json:"src"`
				Dst        string        `json:"dst"`
				ServerName string        `json:"server_name,omitempty"`
				JA3Hash    string        `json:"ja3_hash"`
				JA3Raw     string        `json:"ja3_raw_string"`
				JA4        string        `json:"ja4,omitempty"`
				JA3SHash   string        `json:"ja3s_hash,omitempty"`
				JA3SRaw    string        `json:"ja3s_raw_string,omitempty"`
				Match      *db.Signature `json:"signature_match"`
			}
			out := jsonPcapResult{
				Src:        fp.Src,
				Dst:        fp.Dst,
				ServerName: fp.ServerName,
				JA3Hash:    fp.JA3.Hash,
				JA3Raw:     fp.JA3.RawString,
				JA4:        fp.JA4,
			}
			if !fp.Timestamp.IsZero() {
				out.Timestamp = fp.Timestamp.UTC().Format(time.RFC3339Nano)
			}
			if fp.JA3S != nil {
				out.JA3SHash = fp.JA3S.Hash
				out.JA3SRaw = fp.JA3S.RawString
			}
			out.Match = db.Lookup(fp.JA3.Hash)
			report.PrintJSONLine(out)
		}
		return
	}

	for _, fp := range results {
		sig := db.Lookup(fp.JA3.Hash)
		report.PrintPcapEvent(&fp, sig)
	}
}
