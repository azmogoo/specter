# specter

Pure Go offline analyzer for libpcap captures. Specter aggregates IPv4 flows and applies lightweight heuristics for beaconing, DNS noise, and DGA-like domain labels.

## Build

```bash
make build
```

## Usage

```bash
./specter capture.pcap
```

The tool prints a text report to stdout: packet and flow counts, top flows, and ranked findings.

## Heuristics

- **Beacon** — low jitter between packets on the same flow
- **DNS** — frequently observed query names
- **DGA** — high Shannon entropy on long domain labels

## License

MIT — see [LICENSE](LICENSE).
