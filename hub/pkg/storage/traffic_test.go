package storage

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestTrafficOverviewAndFlows(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "traffic_test.db")
	store, err := New(dbPath)
	if err != nil {
		t.Fatalf("storage.New() failed: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC()
	// Insert batch of test events
	events := []Event{
		{
			Timestamp:   now.Add(-10 * time.Minute),
			EndpointID:  "ep-01",
			Layer:       "c-agent-raw",
			Action:      "PERMIT",
			Direction:   "OUTBOUND",
			Protocol:    6,
			SrcIP:       "10.0.0.10",
			DstIP:       "142.250.190.46",
			SrcPort:     49152,
			DstPort:     443,
			ProcessPath: "/usr/bin/curl",
			Domain:      "google.com",
			Country:     "US",
			BytesIn:     4500,
			BytesOut:    1200,
		},
		{
			Timestamp:   now.Add(-5 * time.Minute),
			EndpointID:  "ep-01",
			Layer:       "c-agent-raw",
			Action:      "BLOCK",
			Direction:   "OUTBOUND",
			Protocol:    6,
			SrcIP:       "10.0.0.10",
			DstIP:       "198.51.100.1",
			SrcPort:     49153,
			DstPort:     80,
			ProcessPath: "/usr/bin/malware",
			Domain:      "evil.com",
			Country:     "RU",
			BytesIn:     0,
			BytesOut:    0,
		},
		{
			Timestamp:   now.Add(-2 * time.Minute),
			EndpointID:  "ep-02",
			Layer:       "c-agent-raw",
			Action:      "PERMIT",
			Direction:   "INBOUND",
			Protocol:    17,
			SrcIP:       "10.0.0.1",
			DstIP:       "10.0.0.20",
			SrcPort:     53,
			DstPort:     53535,
			ProcessPath: "/usr/sbin/systemd-resolved",
			Domain:      "",
			Country:     "US",
			BytesIn:     256,
			BytesOut:    80,
		},
	}

	if err := store.InsertEventsBatch(events); err != nil {
		t.Fatalf("InsertEventsBatch failed: %v", err)
	}

	// 1. Query Overview
	overview, err := store.QueryTrafficOverview(TrafficFilter{
		TenantID: "default",
		Range:    "1h",
	})
	if err != nil {
		t.Fatalf("QueryTrafficOverview failed: %v", err)
	}

	if overview.TotalFlows != 3 {
		t.Errorf("expected 3 total flows, got %d", overview.TotalFlows)
	}
	if overview.MeasuredFlows != 2 {
		t.Errorf("expected 2 measured flows, got %d", overview.MeasuredFlows)
	}
	if overview.Totals.BlockCount != 1 {
		t.Errorf("expected 1 block count, got %d", overview.Totals.BlockCount)
	}
	if overview.Totals.TotalBytes != (4500 + 1200 + 256 + 80) {
		t.Errorf("expected total bytes %d, got %d", (4500 + 1200 + 256 + 80), overview.Totals.TotalBytes)
	}
	if len(overview.Trends) == 0 {
		t.Errorf("expected trend buckets, got 0")
	}

	// 2. Query Flows
	flowsRes, err := store.QueryTrafficFlows(TrafficFilter{
		TenantID: "default",
		Range:    "1h",
		Limit:    10,
	})
	if err != nil {
		t.Fatalf("QueryTrafficFlows failed: %v", err)
	}
	if flowsRes.Total != 3 {
		t.Errorf("expected 3 flows total, got %d", flowsRes.Total)
	}
	if len(flowsRes.Flows) != 3 {
		t.Fatalf("expected 3 flows in page, got %d", len(flowsRes.Flows))
	}
}

// The trend lanes are built by laying out one slot per bucket and filing each
// grouped row into the slot its timestamp falls in. That indexing was done
// through pointers taken into a slice that was still being appended to, so every
// pointer handed out before the last reallocation addressed an abandoned array
// and the rows filed through it were dropped: on a one-hour window at
// one-minute buckets only the last twenty-six of sixty-one slots could receive
// anything, and the console drew an empty first half with every bar packed to
// the right. The existing coverage never saw it because its three events all sat
// in the final ten minutes.
//
// This test spreads one event across every minute of the window, so a slot that
// cannot be written to is a slot that reads zero.
func TestTrendBucketsCoverTheWholeWindow(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "trend_window.db"))
	if err != nil {
		t.Fatalf("storage.New() failed: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC()
	var events []Event
	const minutes = 55
	for i := 1; i <= minutes; i++ {
		events = append(events, Event{
			Timestamp:   now.Add(-time.Duration(i) * time.Minute),
			EndpointID:  "ep-01",
			Layer:       "c-agent-raw",
			Action:      "PERMIT",
			Direction:   "OUTBOUND",
			Protocol:    6,
			SrcIP:       "10.0.0.10",
			DstIP:       "10.0.0.20",
			SrcPort:     49152,
			DstPort:     443,
			ProcessPath: "/usr/bin/curl",
			Country:     "US",
			BytesIn:     int64(100 * i),
			BytesOut:    int64(10 * i),
		})
	}
	if err := store.InsertEventsBatch(events); err != nil {
		t.Fatalf("InsertEventsBatch failed: %v", err)
	}

	overview, err := store.QueryTrafficOverview(TrafficFilter{TenantID: "default", Range: "1h"})
	if err != nil {
		t.Fatalf("QueryTrafficOverview failed: %v", err)
	}
	if overview.TotalFlows != int64(minutes) {
		t.Fatalf("expected %d flows in the window, got %d", minutes, overview.TotalFlows)
	}

	// Every flow the totals counted has to appear in a bucket. A bucket sum
	// short of the total is the defect this test exists for, whatever the cause.
	var bucketFlows, bucketBytes int64
	firstNonEmpty := -1
	for i, bucket := range overview.Trends {
		bucketFlows += bucket.Flows
		bucketBytes += bucket.BytesIn + bucket.BytesOut
		if bucket.Flows > 0 && firstNonEmpty < 0 {
			firstNonEmpty = i
		}
	}
	if bucketFlows != overview.Totals.FlowCount {
		t.Errorf("trend buckets hold %d flows but the window totals %d; buckets are dropping rows",
			bucketFlows, overview.Totals.FlowCount)
	}
	if bucketBytes != overview.Totals.TotalBytes {
		t.Errorf("trend buckets hold %d bytes but the window totals %d", bucketBytes, overview.Totals.TotalBytes)
	}
	// The oldest event is 55 minutes back in a 60 minute window, so the series
	// has to start in its first quarter. Right-packing put it past the middle.
	if firstNonEmpty < 0 || firstNonEmpty > len(overview.Trends)/4 {
		t.Errorf("first populated bucket is %d of %d; the series is packed to the right of the window",
			firstNonEmpty, len(overview.Trends))
	}
	// A bucket must be stamped with a boundary it could actually contain rows
	// for, because the axis label under the bar claims that is what it covers.
	step := time.Minute
	for _, bucket := range overview.Trends {
		if !bucket.Timestamp.Truncate(step).Equal(bucket.Timestamp) {
			t.Fatalf("bucket %s is not aligned to its %s boundary", bucket.Timestamp, step)
		}
	}
}

// The console cannot tell a quiet estate from a hub that only has the last few
// minutes unless the payload says how far back the data goes.
func TestOverviewReportsHowFarBackTelemetryGoes(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "trend_retention.db"))
	if err != nil {
		t.Fatalf("storage.New() failed: %v", err)
	}
	defer store.Close()

	empty, err := store.QueryTrafficOverview(TrafficFilter{TenantID: "default", Range: "1h"})
	if err != nil {
		t.Fatalf("QueryTrafficOverview failed: %v", err)
	}
	if empty.RetainedFrom != nil {
		t.Errorf("a hub holding no telemetry must report no retention floor, got %s", empty.RetainedFrom)
	}

	oldest := time.Now().UTC().Add(-9 * time.Minute)
	if err := store.InsertEventsBatch([]Event{{
		Timestamp: oldest, EndpointID: "ep-01", Layer: "c-agent-raw", Action: "PERMIT",
		Direction: "OUTBOUND", Protocol: 6, SrcIP: "10.0.0.10", DstIP: "10.0.0.20",
		SrcPort: 49152, DstPort: 443, ProcessPath: "/usr/bin/curl", Country: "US",
		BytesIn: 10, BytesOut: 20,
	}}); err != nil {
		t.Fatalf("InsertEventsBatch failed: %v", err)
	}

	// A distinct filter, because the previous answer is cached for 15 seconds.
	overview, err := store.QueryTrafficOverview(TrafficFilter{TenantID: "default", Range: "1h", EndpointID: "ep-01"})
	if err != nil {
		t.Fatalf("QueryTrafficOverview failed: %v", err)
	}
	if overview.RetainedFrom == nil {
		t.Fatalf("expected a retention floor once the hub holds telemetry")
	}
	if drift := overview.RetainedFrom.Sub(oldest); drift > time.Second || drift < -time.Second {
		t.Errorf("retention floor %s does not match the oldest event %s", overview.RetainedFrom, oldest)
	}
	if !overview.RetainedFrom.After(overview.WindowStart) {
		t.Errorf("a floor inside the window must read as later than the window start; floor %s, window from %s",
			overview.RetainedFrom, overview.WindowStart)
	}
}

// TestTrafficFlowListReadsEveryColumn pins that the flow list reads each column
// into its item, including the derived process and protocol names, and that
// another tenant sees none of it.
func TestTrafficFlowListReadsEveryColumn(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "traffic_agree.db"))
	if err != nil {
		t.Fatalf("storage.New() failed: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC().Truncate(time.Second)
	observed := now.Add(-2 * time.Second)
	first := now.Add(-50 * time.Second)
	events := []Event{
		{
			TenantID:                "default",
			Timestamp:               now.Add(-3 * time.Minute),
			EndpointID:              "ep-win",
			Layer:                   "windows-wfp-v1",
			Action:                  "PERMIT",
			Direction:               "OUTBOUND",
			Protocol:                17,
			SrcIP:                   "10.0.0.31",
			DstIP:                   "192.0.2.53",
			SrcPort:                 51000,
			DstPort:                 53,
			ProcessPath:             `C:\Program Files\Example\example.exe`,
			ProcessID:               4321,
			Domain:                  "example.invalid",
			Country:                 "US",
			BytesIn:                 512,
			BytesOut:                128,
			ProcessInstanceID:       "boot-1:4321:1",
			ParentPID:               700,
			ParentProcessInstanceID: "boot-1:700:1",
			CommandLine:             `"C:\Program Files\Example\example.exe" --sync`,
			UserIdentity:            `EXAMPLE\user`,
			ExecutableSHA256:        "b8f88636e08c48a73a6e975ff8f407b0cf9fe7ebae665e8a69e3805bfde960c1",
			AttributionStatus:       "authoritative",
			ObservedAt:              &observed,
			Observation:             FlowObservation{Incomplete: true, Source: "udp-observed", Count: 3, FirstAt: &first, Lost: 1},
		},
		{
			TenantID:    "default",
			Timestamp:   now.Add(-2 * time.Minute),
			EndpointID:  "ep-lin",
			Layer:       "linux-socket-v1",
			Action:      "BLOCK",
			Direction:   "INBOUND",
			Protocol:    6,
			SrcIP:       "198.51.100.7",
			DstIP:       "10.0.0.32",
			SrcPort:     40000,
			DstPort:     22,
			ProcessPath: "",
			Country:     "NL",
		},
		{
			TenantID:    "default",
			Timestamp:   now.Add(-1 * time.Minute),
			EndpointID:  "ep-lin",
			Layer:       "linux-socket-v1",
			Action:      "PERMIT",
			Direction:   "OUTBOUND",
			Protocol:    6,
			SrcIP:       "10.0.0.32",
			DstIP:       "203.0.113.9",
			SrcPort:     40001,
			DstPort:     443,
			ProcessPath: "/usr/bin/curl",
			ProcessID:   99,
			BytesIn:     2048,
			BytesOut:    300,
		},
		{
			TenantID:    "default",
			Timestamp:   now.Add(-30 * time.Second),
			EndpointID:  "ep-lin",
			Layer:       "linux-socket-v1",
			Action:      "PERMIT",
			Direction:   "OUTBOUND",
			Protocol:    1,
			SrcIP:       "10.0.0.32",
			DstIP:       "203.0.113.10",
			ProcessPath: "/opt/app/",
		},
	}
	if err := store.InsertEventsBatch(events); err != nil {
		t.Fatalf("InsertEventsBatch failed: %v", err)
	}

	res, err := store.QueryTrafficFlows(TrafficFilter{TenantID: "default", Range: "1h", Limit: 10})
	if err != nil {
		t.Fatalf("QueryTrafficFlows failed: %v", err)
	}
	if len(res.Flows) != len(events) {
		t.Fatalf("expected %d flows, got %d", len(events), len(res.Flows))
	}

	names := map[string]string{}
	for _, listed := range res.Flows {
		names[listed.EndpointID+"|"+listed.DstIP] = listed.ProcessName + "|" + listed.ProtoName
	}

	want := map[string]string{
		"ep-win|192.0.2.53":   "example.exe|UDP",
		"ep-lin|10.0.0.32":    "unknown|TCP",
		"ep-lin|203.0.113.9":  "curl|TCP",
		"ep-lin|203.0.113.10": "unknown|ICMP",
	}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("process|protocol names = %v, want %v", names, want)
	}

	var win TrafficFlowItem
	for _, f := range res.Flows {
		if f.EndpointID == "ep-win" {
			win = f
		}
	}
	if win.ObservedAt == nil || !win.ObservedAt.Equal(observed) || win.ObservedAt.Location() != time.UTC {
		t.Errorf("ObservedAt = %v, want %v in UTC", win.ObservedAt, observed)
	}
	if win.ProcessID != 4321 || win.ParentPID != 700 || win.CommandLine == "" || win.UserIdentity == "" ||
		win.ExecutableSHA256 == "" || win.AttributionStatus != "authoritative" || win.ParentProcessInstanceID == "" {
		t.Errorf("lineage fields not read back: %+v", win)
	}
	if !win.Observation.Incomplete || win.Observation.Source != "udp-observed" || win.Observation.Count != 3 {
		t.Errorf("observation not read back: %+v", win.Observation)
	}

	other, err := store.QueryTrafficFlows(TrafficFilter{TenantID: "other-tenant", Range: "1h", Limit: 10})
	if err != nil {
		t.Fatalf("QueryTrafficFlows for another tenant failed: %v", err)
	}
	if len(other.Flows) != 0 {
		t.Errorf("another tenant sees %d flows", len(other.Flows))
	}
}

// The first two in-window samples share the exact-start minute row. Dropping
// that row loses both samples. The rows either side must stay out.
func TestTrafficWindowBoundaries(t *testing.T) {
	s := newTestStore(t)
	start := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	end := start.Add(time.Minute)
	after := servedSample(end.Add(time.Second), 50004)
	after.SrcPort = 8443 // separate row in the same minute as the end
	if err := s.InsertTelemetryBatch([]Event{
		servedSample(start.Add(-time.Second), 50000),
		servedSample(start, 50001), servedSample(start.Add(30*time.Second), 50002),
		servedSample(end, 50003), after,
	}, "web", "office"); err != nil {
		t.Fatal(err)
	}

	// Use the same store to exercise the overview and conversation caches.
	for _, tc := range []struct {
		from          time.Time
		samples, rows int64
	}{
		{start, 3, 2},
		{start.Add(time.Nanosecond), 1, 1},
		{start.In(time.FixedZone("offset", -5*3600)), 3, 2},
	} {
		f := TrafficFilter{TenantID: "default", From: tc.from, To: end}
		o, err := s.QueryTrafficOverview(f)
		if err != nil {
			t.Fatal(err)
		}
		if o.TotalFlows != tc.samples || o.Totals.BytesIn != 100*tc.samples {
			t.Errorf("from %v overview=%+v, want %d samples", tc.from, o.Totals, tc.samples)
		}
		c, err := s.QueryTrafficConversations(f, ConversationQuery{})
		if err != nil {
			t.Fatal(err)
		}
		if c.MatchingFlows != tc.samples || c.MatchingBytesIn != 100*tc.samples {
			t.Errorf("from %v conversations=%d, want %d samples", tc.from, c.MatchingFlows, tc.samples)
		}
		page, err := s.QueryTrafficFlows(f)
		if err != nil {
			t.Fatal(err)
		}
		if page.Total != tc.rows || int64(len(page.Flows)) != tc.rows {
			t.Errorf("from %v page has %d of %d rows, want %d", tc.from, len(page.Flows), page.Total, tc.rows)
		} else if !page.Flows[0].Timestamp.Equal(end) || (tc.rows == 2 && !page.Flows[1].Timestamp.Equal(start)) {
			t.Errorf("from %v page includes a row outside the window", tc.from)
		}
		var evidence []TopologyConversation
		for _, dest := range []*[]TopologyConversation{nil, &evidence} {
			g, err := s.topologyGraphBetween(tc.from, end, end.Sub(tc.from), dest)
			if err != nil {
				t.Fatal(err)
			}
			if g.Metrics.TotalFlowCount != tc.samples {
				t.Errorf("from %v topology (workspace=%t)=%d, want %d samples", tc.from, dest != nil, g.Metrics.TotalFlowCount, tc.samples)
			}
		}
	}
}

func TestTrafficWindowIndexRange(t *testing.T) {
	s := newTestStore(t)
	start := time.Now().UTC().Truncate(time.Minute)
	for endpoint, index := range map[string]string{"": "idx_flows_time", "e1": "idx_flows_endpoint_time"} {
		where, args, _ := buildTrafficWhere(TrafficFilter{TenantID: "default", EndpointID: endpoint}, start, start.Add(time.Hour))
		rows, err := s.db.Query("EXPLAIN QUERY PLAN SELECT SUM(samples) FROM events"+where, args...)
		if err != nil {
			t.Fatal(err)
		}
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
		rows.Close()
		details := strings.Join(plan, "\n")
		if !strings.Contains(details, index) || !strings.Contains(details, "timestamp>? AND timestamp<?") {
			t.Errorf("expected a bounded seek on %s, got %s", index, details)
		}
	}
}
