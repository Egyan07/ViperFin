<p align="center">
  <img src="https://img.shields.io/badge/go-1.21%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.21+">
  <img src="https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen" alt="No dependencies">
  <a href="https://github.com/Egyan07/ViperFin/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Egyan07/ViperFin/ci.yml?label=CI&logo=githubactions&logoColor=white" alt="CI"></a>
</p>

# ViperFin

JA3 and JA3S TLS fingerprinting in Go, standard library only.

## What it does

Every TLS connection opens with a ClientHello, sent in clear, before any encryption exists. That message lists the TLS versions, cipher suites, extensions, curves and point formats the client supports. Different software produces different combinations, and the combination is stable enough to tell Chrome from curl from a Cobalt Strike beacon.

JA3 turns that combination into a string and hashes it with MD5. ViperFin captures the handshake, computes the hash, and matches it against a local signature database. No external API, no machine learning, no agent.

JA3S does the same job for the server side, which is how you tell nginx from an appliance you did not know was there.

ViperFin also computes JA4 for clients. JA4 is the successor to JA3: it sorts cipher suites and extensions before hashing with SHA-256, so a client that shuffles its lists keeps the same fingerprint. JA4S is not included because FoxIO licenses it separately from the BSD-3-Clause JA4 algorithm.

## Modes

**client** connects to a target, captures your own ClientHello, and reports what the connection looks like from the outside.

```bash
./viperfin client google.com:443
./viperfin client example.com:443 --verbose
./viperfin client 10.0.0.1:8443 --insecure --json
```

**server** listens, generates a self-signed certificate, and fingerprints every client that connects. Useful for seeing what a tool actually sends.

```bash
./viperfin server --port 4443
./viperfin server --port 8443 --json >> fingerprints.jsonl
```

```bash
curl -k https://localhost:4443
```

**pcap** reads a saved capture (classic pcap or pcapng) and fingerprints every TLS ClientHello in it. No traffic is sent. TCP segments are reassembled per flow, and a matching ServerHello adds JA3S.

```bash
./viperfin pcap capture.pcap
./viperfin pcap capture.pcapng --json > fingerprints.jsonl
```

**lookup** queries the signature database directly.

```bash
./viperfin lookup 6bea65232d17d4884c427918d6c3abf0
./viperfin lookup --list
./viperfin lookup --list --threat malicious
```

## Flags

| Mode | Flag | Effect |
|---|---|---|
| client | `--json` | One JSON object instead of the text report |
| client | `--verbose` | Prints cipher suites, extensions and curves in full |
| client | `--insecure` | Skips certificate verification, and says so in the output |
| client | `--db` | Load JA3 signatures from a JSON file instead of the built-in database |
| server | `--host` | Interface address to bind, default all interfaces |
| server | `--port` | Listen port, default 4443 |
| server | `--max-conns` | Maximum concurrent connections, default 256 |
| server | `--timeout` | Per-connection handshake timeout, default 15s |
| server | `--json` | One JSON object per line (JSONL), pipe friendly |
| server | `--verbose` | Full cipher suite details per connection |
| server | `--db` | Same as client `--db` |
| pcap | `--json` | One JSON object per fingerprint (JSONL) |
| pcap | `--db` | Same as client `--db` |
| lookup | `--db` | Same as client `--db` |

`--insecure` prints a warning every time it is used. A certificate mismatch is itself worth seeing, and silencing it without a trace is how a MITM goes unnoticed in a lab.

Status and warning messages go to stderr. JSON output goes to stdout, so it can be piped safely.

## Signature database

22 fingerprints embedded in the binary, each with a label, a category and a threat level. Use `--db <file>` with client, server, or lookup to load a JSON file with the same schema instead; an entry can include an optional `source` field.

| Category | Examples |
|---|---|
| Browsers | Chrome 107+, Firefox 105+, Safari 16, Tor Browser |
| Tools | curl, wget, Python requests, Go net/http, OpenSSL s_client, Java HttpsURLConnection |
| Penetration testing | Metasploit, Nmap SSL scan |
| Scanners | Masscan, Shodan crawler |
| Malware C2 | Cobalt Strike (two variants), Sliver, Brute Ratel C4, Emotet, TrickBot, Dridex, QakBot |

The list is small on purpose. A JA3 hash is only useful if the label is right, and a wrong label is worse than no label.

The starter entries do not carry a source yet, so treat a match as a hint, not proof of malware. Check the source or the traffic before you block anything.

## How the hash is built

The ClientHello fields are joined in order:

```
SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
769,47-53-5-10-49161,0-10-11,23-24,0
```

that string is hashed with MD5, and the hex digest is the JA3 fingerprint.

GREASE values (RFC 8701) are removed before hashing. Browsers insert random GREASE values on every connection to stop the protocol ossifying, so leaving them in would produce a different hash each time and the fingerprint would be worthless.

## Build

Go 1.21 or later, no dependencies to download.

```bash
./scripts/build.sh
```

or cross-compile directly:

```bash
GOOS=windows GOARCH=amd64 go build -o viperfin.exe ./cmd/viperfin
GOOS=linux   GOARCH=amd64 go build -o viperfin ./cmd/viperfin
```

The binary moves between environments without a runtime, so building on Linux and running the capture on a Windows host works fine.

Pushing a version tag (for example `v1.1.2`) runs the release workflow: it builds the five binaries and publishes them with a `SHA256SUMS` file.

## Tests

Tests cover the JA3 computation, handshake parser, server mode and signature database. The parser also has fuzz targets for malformed and truncated input.

```bash
go test ./...
go test -race ./...
go test -bench . ./tls
```

CI runs the suite with the race detector and cross-compiles for Windows, Linux and macOS.

## Limits

| Limit | Detail |
|---|---|
| Fingerprints drift | Browser and malware TLS stacks change between releases. A hash older than a year is a guess |
| TLS 1.3 and ECH | The extension list is thinner and Encrypted Client Hello hides what used to be visible. Fingerprinting gets harder every year |
| Passive capture only | Reads saved pcap and pcapng files. It does not capture from a live interface. Packet fragments are skipped, and a flow with port reuse in a long capture shows the first ClientHello only |
| Connection limit | Server mode handles up to 256 connections at the same time. Extra connections are closed |
| Self-signed server cert | The server mode certificate is generated at start. Clients must skip verification to connect |
| Small database | 22 entries is a starting point, not threat intelligence |

## License

MIT. See [LICENSE](LICENSE).

## Author

Egyan07, [github.com/Egyan07](https://github.com/Egyan07)
