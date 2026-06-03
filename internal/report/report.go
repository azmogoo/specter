package report

import (
	"fmt"
	"io"
	"sort"

	"github.com/azmogoo/specter/internal/analyze"
	"github.com/azmogoo/specter/internal/detect"
)

// WriteText renders a human-readable analysis summary to w.
func WriteText(w io.Writer, res analyze.Result) error {
	if _, err := fmt.Fprintln(w, "specter report"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "file: %s\n", res.Path); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "packets: %d\n", res.Packets); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "flows: %d\n", len(res.Flows)); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, ""); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "top flows:"); err != nil {
		return err
	}
	limit := 10
	if len(res.Flows) < limit {
		limit = len(res.Flows)
	}
	for i := 0; i < limit; i++ {
		r := res.Flows[i]
		line := fmt.Sprintf("  %s packets=%d bytes=%d", r.Key, r.Packets, r.Bytes)
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w, ""); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "findings:"); err != nil {
		return err
	}
	if len(res.Findings) == 0 {
		if _, err := fmt.Fprintln(w, "  (none)"); err != nil {
			return err
		}
		return nil
	}
	fs := append([]detect.Finding(nil), res.Findings...)
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Severity == fs[j].Severity {
			return fs[i].Kind < fs[j].Kind
		}
		return severityRank(fs[i].Severity) > severityRank(fs[j].Severity)
	})
	for _, f := range fs {
		line := fmt.Sprintf("  [%s/%s] %s — %s", f.Severity, f.Kind, f.Summary, f.Detail)
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	return nil
}

func severityRank(s string) int {
	switch s {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
