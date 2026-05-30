package detect

import (
	"fmt"
	"math"
	"strings"

	"github.com/azmogoo/specter/internal/flow"
)

// Finding is one heuristic alert with severity and detail text.
type Finding struct {
	Kind     string
	Severity string
	Summary  string
	Detail   string
}

// Options tune heuristic thresholds.
type Options struct {
	MinBeaconPackets int
	MaxBeaconJitter  float64
	DGAEntropyMin    float64
	DGALabelMinLen   int
}

// DefaultOptions returns sensible defaults for offline PCAP triage.
func DefaultOptions() Options {
	return Options{
		MinBeaconPackets: 8,
		MaxBeaconJitter:  0.35,
		DGAEntropyMin:    3.8,
		DGALabelMinLen:   12,
	}
}

// ScanFlows evaluates beacon-like periodic flows.
func ScanFlows(records []*flow.Record, opt Options) []Finding {
	var out []Finding
	for _, rec := range records {
		if rec.Packets < opt.MinBeaconPackets {
			continue
		}
		deltas := rec.InterArrivalSeconds()
		if len(deltas) < opt.MinBeaconPackets-1 {
			continue
		}
		mean, std := meanStd(deltas)
		if mean <= 0 {
			continue
		}
		jitter := std / mean
		if jitter <= opt.MaxBeaconJitter {
			out = append(out, Finding{
				Kind:     "beacon",
				Severity: "medium",
				Summary:  fmt.Sprintf("periodic flow %s (~%.1fs)", rec.Key, mean),
				Detail:   fmt.Sprintf("packets=%d jitter=%.2f mean_interval=%.2fs", rec.Packets, jitter, mean),
			})
		}
	}
	return out
}

// ScanDNSFlags noisy or rare query patterns (NXDOMAIN-heavy names tracked upstream).
func ScanDNSFlags(queries map[string]int) []Finding {
	var out []Finding
	for name, count := range queries {
		if count >= 5 && strings.Contains(name, "local") {
			continue
		}
		if count >= 20 {
			out = append(out, Finding{
				Kind:     "dns",
				Severity: "low",
				Summary:  fmt.Sprintf("frequent DNS query %s", name),
				Detail:   fmt.Sprintf("count=%d", count),
			})
		}
	}
	return out
}

// ScanDGA scores query labels with high Shannon entropy.
func ScanDGA(names []string, opt Options) []Finding {
	seen := make(map[string]struct{})
	var out []Finding
	for _, name := range names {
		label := strings.ToLower(name)
		if _, ok := seen[label]; ok {
			continue
		}
		seen[label] = struct{}{}
		base := label
		if i := strings.Index(label, "."); i > 0 {
			base = label[:i]
		}
		if len(base) < opt.DGALabelMinLen {
			continue
		}
		e := shannonEntropy(base)
		if e >= opt.DGAEntropyMin {
			out = append(out, Finding{
				Kind:     "dga",
				Severity: "high",
				Summary:  fmt.Sprintf("high-entropy domain label %s", base),
				Detail:   fmt.Sprintf("entropy=%.2f length=%d fqdn=%s", e, len(base), label),
			})
		}
	}
	return out
}

func meanStd(vals []float64) (mean, std float64) {
	if len(vals) == 0 {
		return
	}
	var sum float64
	for _, v := range vals {
		sum += v
	}
	mean = sum / float64(len(vals))
	var varSum float64
	for _, v := range vals {
		d := v - mean
		varSum += d * d
	}
	std = math.Sqrt(varSum / float64(len(vals)))
	return
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := make(map[rune]int)
	for _, r := range s {
		freq[r]++
	}
	var ent float64
	n := float64(len(s))
	for _, c := range freq {
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}
