package flow

import (
	"fmt"
	"sort"
	"time"
)

// Key identifies a unidirectional flow (5-tuple).
type Key struct {
	SrcIP   string
	DstIP   string
	SrcPort uint16
	DstPort uint16
	Proto   uint8
}

func (k Key) String() string {
	return fmt.Sprintf("%s:%d -> %s:%d proto=%d", k.SrcIP, k.SrcPort, k.DstIP, k.DstPort, k.Proto)
}

// Record holds aggregated statistics for one flow.
type Record struct {
	Key       Key
	Packets   int
	Bytes     int
	FirstSeen time.Time
	LastSeen  time.Time
	Times     []time.Time
}

// Table aggregates packets into flow records.
type Table struct {
	rows map[Key]*Record
}

// NewTable creates an empty flow table.
func NewTable() *Table {
	return &Table{rows: make(map[Key]*Record)}
}

// Observe updates aggregation for one packet observation.
func (t *Table) Observe(k Key, ts time.Time, nbytes int) {
	rec, ok := t.rows[k]
	if !ok {
		rec = &Record{Key: k, FirstSeen: ts, LastSeen: ts}
		t.rows[k] = rec
	}
	rec.Packets++
	rec.Bytes += nbytes
	if ts.Before(rec.FirstSeen) {
		rec.FirstSeen = ts
	}
	if ts.After(rec.LastSeen) {
		rec.LastSeen = ts
	}
	rec.Times = append(rec.Times, ts)
}

// Records returns all flow records sorted by packet count descending.
func (t *Table) Records() []*Record {
	out := make([]*Record, 0, len(t.rows))
	for _, r := range t.rows {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Packets == out[j].Packets {
			return out[i].Bytes > out[j].Bytes
		}
		return out[i].Packets > out[j].Packets
	})
	return out
}

// InterArrivalSeconds returns sorted deltas between consecutive timestamps.
func (r *Record) InterArrivalSeconds() []float64 {
	if len(r.Times) < 2 {
		return nil
	}
	ts := append([]time.Time(nil), r.Times...)
	sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
	out := make([]float64, 0, len(ts)-1)
	for i := 1; i < len(ts); i++ {
		out = append(out, ts[i].Sub(ts[i-1]).Seconds())
	}
	return out
}
