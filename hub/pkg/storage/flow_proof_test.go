package storage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRecentPeerObservation(t *testing.T) {
	s := newTestStore(t)
	now := time.Date(2026, 1, 2, 12, 5, 30, 100, time.UTC)
	const window = 5 * time.Minute
	cutoff := now.Add(-window)
	check := func(enrolled, want time.Time) {
		t.Helper()
		got, err := s.RecentPeerObservation(t.Context(), "default", "e1", enrolled, now, window)
		if err != nil || !got.Equal(want) {
			t.Errorf("enrolled %v: observation %v, want %v, err %v", enrolled, got, want, err)
		}
	}
	otherTenant, otherEndpoint := sampleFlow(now, 1), sampleFlow(now, 2)
	otherTenant.TenantID, otherEndpoint.EndpointID = "other", "e10"
	old := sampleFlow(cutoff.Truncate(time.Minute), 3)
	old.ObservedAt = &now // process enrichment cannot refresh a network observation
	events := []Event{otherTenant, otherEndpoint, old, sampleFlow(cutoff, 4), sampleFlow(now.Add(time.Nanosecond), 5)}
	for _, peer := range []string{"", "0.0.0.0", "::", "::ffff:0.0.0.0", "bad-address"} {
		ev := sampleFlow(now, 6)
		ev.DstIP = peer
		events = append(events, ev)
	}
	if err := s.InsertEventsBatch(events); err != nil {
		t.Fatal(err)
	}
	enrolled := cutoff.Add(-time.Hour)
	check(enrolled, time.Time{}) // exactly at the freshness cutoff is stale
	// A replay can merge a fresh sample into a row whose indexed timestamp
	// is well before the cutoff, but still within the same minute.
	at := cutoff.Add(time.Nanosecond)
	if err := s.InsertEventsBatch([]Event{old, sampleFlow(at, 7)}); err != nil {
		t.Fatal(err)
	}
	if flowCount(t, s, "SELECT COUNT(*) FROM flows WHERE timestamp=? AND last_at=?", flowTime(old.Timestamp), at.UnixNano()) != 1 {
		t.Fatal("fixture did not merge across the freshness cutoff")
	}
	check(enrolled, at)
	check(at, at)
	check(at.Add(time.Nanosecond), time.Time{})

	// A row with no observation interval has only whole-second precision.
	plain := sampleFlow(now, 8)
	plain.Observation = FlowObservation{}
	plain.DstIP = "2001:db8::1"
	if err := s.InsertEvent(plain); err != nil {
		t.Fatal(err)
	}
	check(now, now.Truncate(time.Second))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.RecentPeerObservation(ctx, "default", "e1", enrolled, now, window); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled proof lookup: %v", err)
	}
}

func TestRecentPeerObservationUsesEndpointTimeRange(t *testing.T) {
	s := newTestStore(t)
	now := time.Now().UTC()
	rows, err := s.db.Query("EXPLAIN QUERY PLAN "+recentPeerSQL, "e1", "default", flowTime(now.Add(-time.Minute)), now)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	details := strings.Join(plan, "\n")
	if !strings.Contains(details, "idx_flows_endpoint_time (endpoint_ref=? AND timestamp>? AND timestamp<?)") || strings.Contains(details, "TEMP B-TREE") {
		t.Errorf("expected an ordered endpoint time range, got %s", details)
	}
}
