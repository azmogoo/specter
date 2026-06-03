package analyze

import (
	"io"

	"github.com/azmogoo/specter/internal/detect"
	"github.com/azmogoo/specter/internal/flow"
	"github.com/azmogoo/specter/internal/pcap"
)

// Result is the full output of a PCAP analysis run.
type Result struct {
	Path      string
	Packets   int
	Flows     []*flow.Record
	Findings  []detect.Finding
	DNSCounts map[string]int
}

// Options controls detection thresholds passed to heuristics.
type Options struct {
	Detect detect.Options
}

// DefaultOptions returns default analysis settings.
func DefaultOptions() Options {
	return Options{Detect: detect.DefaultOptions()}
}

// Run reads path and produces aggregated flows plus heuristic findings.
func Run(path string, opt Options) (Result, error) {
	rd, err := pcap.OpenFile(path)
	if err != nil {
		return Result{}, err
	}
	defer rd.Close()

	tbl := flow.NewTable()
	dnsCounts := make(map[string]int)
	var dnsNames []string
	packets := 0

	for {
		pkt, err := rd.Next()
		if err != nil {
			if err == io.EOF {
				break
			}
			return Result{}, err
		}
		packets++
		src, dst, proto, sport, dport, payload, ok := pcap.ParseIPv4(pkt)
		if !ok {
			continue
		}
		k := flow.Key{SrcIP: src, DstIP: dst, SrcPort: sport, DstPort: dport, Proto: proto}
		tbl.Observe(k, pkt.Timestamp, pkt.CaptureLen)

		if proto == 17 && (sport == 53 || dport == 53) {
			q, ok := pcap.ParseDNSQuery(payload)
			if ok {
				dnsCounts[q]++
				dnsNames = append(dnsNames, q)
			}
		}
	}

	records := tbl.Records()
	var findings []detect.Finding
	findings = append(findings, detect.ScanFlows(records, opt.Detect)...)
	findings = append(findings, detect.ScanDNSFlags(dnsCounts)...)
	findings = append(findings, detect.ScanDGA(dnsNames, opt.Detect)...)

	return Result{
		Path:      path,
		Packets:   packets,
		Flows:     records,
		Findings:  findings,
		DNSCounts: dnsCounts,
	}, nil
}
