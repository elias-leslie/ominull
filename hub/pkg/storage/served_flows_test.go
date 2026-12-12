package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func servedSample(at time.Time, client uint16) Event {
	ev := sampleFlow(at, 443)
	ev.DstPort = client
	ev.ProcessPath, ev.CommandLine = "/usr/sbin/nginx", "nginx: worker process"
	ev.Domain = ""
	return ev
}

// A full UTC day on a busy listener: four peers each open sixteen sockets
// per minute, spread over two uploads. Measure ingestion separately from
// the uncached conversation query and the store's own size report.
func BenchmarkServedTelemetryDay(b *testing.B) {
	peers := [...]string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}
	const uploads = 24 * 60 * 2
	end := time.Now().UTC().Truncate(24 * time.Hour)
	start := end.Add(-24 * time.Hour)
	for b.Loop() {
		b.StopTimer()
		s, err := New(filepath.Join(b.TempDir(), "served.db"))
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		var batch [32]Event
		for i := range uploads {
			at := start.Add((time.Duration(i)*30 + 5) * time.Second)
			for j := range batch {
				ev := servedSample(at, uint16(40000+(i*len(batch)+j)/len(peers)))
				ev.DstIP = peers[j%len(peers)]
				batch[j] = ev
			}
			if err := s.InsertTelemetryBatch(batch[:], "web", "office"); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		before := time.Now()
		result, err := s.QueryTrafficConversations(TrafficFilter{TenantID: "default", From: start, To: end}, ConversationQuery{})
		if err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(time.Since(before).Microseconds())/1000, "ms/query")
		if result.Counts.In != len(peers) || result.MatchingFlows != int64(uploads*len(batch)) {
			b.Fatalf("conversations=%+v flows=%d", result.Counts, result.MatchingFlows)
		}
		for table, query := range map[string]string{
			"flows":         "SELECT COUNT(*), SUM(samples) FROM flows",
			"comm_profiles": "SELECT COUNT(*), SUM(event_count) FROM comm_profiles",
		} {
			var rows, samples int
			if err := s.db.QueryRow(query).Scan(&rows, &samples); err != nil {
				b.Fatal(err)
			}
			if samples != uploads*len(batch) {
				b.Fatalf("%s samples=%d", table, samples)
			}
			b.ReportMetric(float64(rows), table+"/day")
		}
		if err := s.RefreshDataReport(DefaultRetention()); err != nil {
			b.Fatal(err)
		}
		report := s.DataReport()
		if report.Estimated || report.HotBusyMBPerDay == 0 {
			b.Fatal("missing measured data size")
		}
		b.ReportMetric(report.HotBusyMBPerDay, "flow-MiB/day")
		b.ReportMetric(report.HotMBPerEPDay, "hot-MiB/day")
		if err := s.Close(); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
	}
}

func TestServedFlowEvidence(t *testing.T) {
	s := newTestStore(t)
	at := time.Now().UTC().Truncate(time.Minute).Add(-5*time.Minute + 10*time.Second)
	first := servedSample(at, 51001)
	first.Observation.Lost, first.Observation.Incomplete = 3, true
	last := servedSample(at.Add(30*time.Second+123*time.Nanosecond), 51002)
	last.ObservedAt = &last.Timestamp
	last.Observation.Lost = 2
	replay := servedSample(at.Add(-time.Second), 51003)
	replay.BytesIn, replay.BytesOut = 0, 0
	replay.ObservedAt = &replay.Timestamp
	for _, batch := range [][]Event{{first, last}, {replay}} {
		before := append([]Event(nil), batch...)
		if err := s.InsertTelemetryBatch(batch, "web", "office"); err != nil {
			t.Fatal(err)
		}
		for i, ev := range batch {
			if ev != before[i] {
				t.Fatalf("detector input changed: %+v", ev)
			}
		}
	}
	events, err := s.QueryEvents("default", "e1", 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("got %d minute rows, want 1: %v", len(events), err)
	}
	ev := events[0]
	if ev.SrcPort != 443 || ev.DstPort != first.DstPort || ev.Direction != first.Direction || ev.BytesIn != 200 || ev.BytesOut != 80 ||
		!ev.Timestamp.Equal(at) || ev.ObservedAt == nil || !ev.ObservedAt.Equal(last.Timestamp) {
		t.Errorf("lost first tuple, bytes or observation time: %+v", ev)
	}
	if o := ev.Observation; o.Count != 6 || o.Lost != 5 || !o.Incomplete ||
		o.FirstAt == nil || !o.FirstAt.Equal(*replay.Observation.FirstAt) || o.LastAt == nil || !o.LastAt.Equal(last.Timestamp) {
		t.Errorf("observation evidence: %+v", o)
	}
	if flowCount(t, s, "SELECT COUNT(*) FROM flows WHERE samples=3 AND measured=2") != 1 ||
		flowCount(t, s, "SELECT COUNT(*) FROM bandwidth_buckets WHERE flow_count=3 AND measured_count=2 AND bytes_in=200 AND bytes_out=80") != 1 {
		t.Error("sample or bandwidth counters changed")
	}
	profiles, err := s.ListCommProfiles("endpoint", "e1", 10)
	if err != nil || len(profiles) != 1 {
		t.Fatalf("profiles=%+v err=%v", profiles, err)
	}
	if p := profiles[0]; p.DstIP != first.DstIP || p.Direction != "INBOUND" || p.DstPort != 443 || p.EventCount != 3 || p.TotalBytesIn != 200 || p.TotalBytesOut != 80 ||
		!p.FirstSeen.Equal(replay.Timestamp) || !p.LastSeen.Equal(last.Timestamp) {
		t.Errorf("served profile: %+v", p)
	}
	// A finding retains the detector's exact client port, even if it wasn't
	// the representative socket of the minute.
	if err := s.CreateAnomalyAlert(AnomalyAlert{ID: "later-client", TenantID: "default", EndpointID: "e1",
		ProcessPath: last.ProcessPath, DstIP: last.DstIP, DstPort: last.DstPort, Timestamp: last.Timestamp}); err != nil {
		t.Fatal(err)
	}
	result, err := s.QueryTrafficConversations(TrafficFilter{TenantID: "default", Range: "1h", Port: 443}, ConversationQuery{})
	if err != nil || len(result.Conversations) != 1 {
		t.Fatalf("conversations=%+v err=%v", result, err)
	}
	if c := result.Conversations[0]; c.Direction != "in" || c.Port != 443 || c.Flows != 3 || c.MeasuredFlows != 2 ||
		c.Findings == nil || c.Findings.Count != 1 {
		t.Errorf("served conversation: %+v", c)
	}
}

func TestServedFlowKeys(t *testing.T) {
	s := newTestStore(t)
	at := time.Now().UTC().Truncate(time.Minute)
	base := servedSample(at, 50000)
	events := []Event{base, servedSample(at, 50001)}
	for _, change := range []func(*Event){
		func(e *Event) { e.SrcPort, e.DstPort = 50000, 443 }, // same number, opposite role
		func(e *Event) { e.SrcPort = 8443 },
		func(e *Event) { e.Direction = "INBOUND" },
		func(e *Event) { e.Protocol = 17 },
		func(e *Event) { e.Domain = "peer.test" },
		func(e *Event) { e.SNI = "peer.test" },
		func(e *Event) { e.ProcessPath = "/usr/bin/proxy" },
		func(e *Event) { e.DstIP = "2001:db8::2" },
		func(e *Event) { e.EndpointID = "e2" },
	} {
		ev := base
		change(&ev)
		events = append(events, ev)
	}
	wantProfiles := int64(len(events) - 1)
	for _, change := range []func(*Event){
		func(e *Event) { e.Timestamp = at.Add(time.Minute) },
		func(e *Event) { e.ProcessInstanceID = "boot:77:4567" },
		func(e *Event) { e.SrcIP = "10.0.0.6" },
		func(e *Event) { e.Action = "BLOCK" },
		func(e *Event) { e.Observation.ByteBasis = "payload" },
		func(e *Event) { e.AgentSession = "tool:1234" },
	} {
		ev := base
		change(&ev)
		events = append(events, ev)
	}
	if err := s.InsertTelemetryBatch(events, "web", "office"); err != nil {
		t.Fatal(err)
	}
	if n := flowCount(t, s, "SELECT COUNT(*) FROM flows"); n != int64(len(events)-1) {
		t.Errorf("flows=%d want %d", n, len(events)-1)
	}
	if n := flowCount(t, s, "SELECT COUNT(*) FROM comm_profiles"); n != wantProfiles {
		t.Errorf("profiles=%d want %d", n, wantProfiles)
	}
	if n := flowCount(t, s, "SELECT COUNT(*) FROM comm_profiles WHERE direction='OUTBOUND' AND dst_port=443 AND event_count=1"); n != 1 {
		t.Errorf("expected just the actual outbound client in egress history, got %d", n)
	}
}

func TestServedProfileKeepsLoopbackAndClientHistory(t *testing.T) {
	s := newTestStore(t)
	at := time.Now().UTC().Truncate(time.Minute)
	local := servedSample(at, 51000)
	local.DstIP = "::ffff:127.0.0.1"
	client := servedSample(at, 443)
	client.SrcPort, client.Domain = 51000, "first.test"
	if err := s.RecordNetworkCommsBatch([]Event{local, client}, "web", "office"); err != nil {
		t.Fatal(err)
	}
	local.DstIP, local.DstPort = "127.0.0.1", 51001
	client.SrcPort, client.Domain = 51001, "next.test"
	unnamed := client
	unnamed.Domain = ""
	if err := s.InsertTelemetryBatch([]Event{local, client, unnamed}, "web", "office"); err != nil {
		t.Fatal(err)
	}
	if flowCount(t, s, "SELECT COUNT(*) FROM comm_profiles WHERE dst_ip='127.0.0.1' AND dst_port=443 AND direction='OUTBOUND' AND event_count=2") != 1 ||
		flowCount(t, s, "SELECT COUNT(*) FROM comm_profiles WHERE dst_ip=? AND dst_port=443 AND domain='next.test' AND event_count=3", client.DstIP) != 1 {
		t.Error("loopback or outbound client profile split or lost its last known name")
	}
}

func TestServedPortTuningAcrossWriters(t *testing.T) {
	s := newTestStore(t)
	s.db.SetMaxOpenConns(1)
	at := time.Now().UTC().Truncate(time.Minute)
	batch := []Event{servedSample(at, 20000), servedSample(at, 20001)}
	if err := s.InsertTelemetryBatch(batch, "web", "office"); err != nil {
		t.Fatal(err)
	}
	cfg := s.GetDetectionTuning()
	cfg.EphemeralPortFrom = 20000
	if _, err := s.SaveDetectionTuning(cfg, "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertEventsBatch(batch); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordNetworkCommsBatch(batch, "web", "office"); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertTelemetryBatch(batch, "web", "office"); err != nil {
		t.Fatal(err)
	}
	if n := flowCount(t, s, "SELECT COUNT(*) FROM flows WHERE samples=4 AND dst_port=20000"); n != 1 {
		t.Errorf("expected one tuned service row, got %d", n)
	}
	if n := flowCount(t, s, "SELECT COUNT(*) FROM comm_profiles WHERE event_count=4 AND dst_port=443"); n != 1 {
		t.Errorf("expected one tuned service profile, got %d", n)
	}
	for _, port := range []uint16{0, 20000, 20001} {
		ev := servedSample(at, 20002)
		ev.SrcPort = port
		if err := s.InsertEvent(ev); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordNetworkComms(ev, "web", "office"); err != nil {
			t.Fatal(err)
		}
	}
	if n := flowCount(t, s, "SELECT COUNT(*) FROM flows WHERE samples=3 AND dst_port=20002"); n != 1 {
		t.Errorf("zero/ephemeral sources should keep the peer port, got %d rows", n)
	}
	if n := flowCount(t, s, "SELECT COUNT(*) FROM comm_profiles WHERE event_count=3 AND dst_port=20002"); n != 1 {
		t.Errorf("unexpected client profile count %d", n)
	}
}
