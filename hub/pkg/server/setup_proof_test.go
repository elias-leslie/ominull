package server

import (
	"strings"
	"testing"
	"time"

	"ominull/hub/pkg/diagnostics"
	"ominull/hub/pkg/storage"
)

func TestSetupTelemetryFindsCurrentPeerEvidence(t *testing.T) {
	srv, store := setupTestServer(t)
	defer store.Close()
	now := time.Now().UTC()
	// Model a re-enrollment partway through the previous minute so the
	// old and new samples can share a physical row.
	since := now.Truncate(time.Minute).Add(-time.Minute + 20*time.Second)
	ep := storage.Endpoint{ID: "proof-host", TenantID: "default", Status: "online", LastSeenAt: now,
		DriverVersion: srv.agentVersion, RegisteredPackageVersion: srv.agentVersion, ProvenanceStatus: "native",
		UpdateCapability: "deb", InstallType: "deb", PackageIdentifier: linuxAgentPackageID}
	if err := store.UpsertEndpoint(ep); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`INSERT INTO device_credentials
		(id, endpoint_id, tenant_id, credential_hash, created_at, last_used_at)
		VALUES ('fixture', ?, ?, 'unused', ?, ?)`, ep.ID, ep.TenantID, since, now); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordAgentCertHeartbeat(storage.AgentCertState{EndpointID: ep.ID, CredentialOnlyAt: now}); err != nil {
		t.Fatal(err)
	}
	sample := func(at time.Time, peer string) storage.Event {
		return storage.Event{TenantID: ep.TenantID, EndpointID: ep.ID, Timestamp: at, DstIP: peer, DstPort: 443, Protocol: 6,
			Observation: storage.FlowObservation{Count: 1, FirstAt: &at, LastAt: &at}}
	}
	const peer = "192.0.2.12"
	if err := store.InsertEvent(sample(since.Add(-time.Second), peer)); err != nil {
		t.Fatal(err)
	}
	if got := srv.checkSetupTelemetry(t.Context()); got.State != diagnostics.Fail {
		t.Fatalf("an earlier enrollment supplied proof: %+v", got)
	}
	report := trustReportSeen{at: now}
	report.report.IsoSeen = now.Add(3 * time.Hour).Unix()
	srv.trust.mu.Lock()
	srv.trust.init()
	srv.trust.reports[ep.ID] = report
	srv.trust.mu.Unlock()
	if got := srv.checkSetupTelemetry(t.Context()); got.State != diagnostics.Fail || !strings.Contains(got.Summary, "ahead") {
		t.Fatalf("missing clock diagnosis: %+v", got)
	}

	at := since.Add(time.Second)
	if err := store.InsertEvent(sample(at, peer)); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		got := srv.checkSetupTelemetry(t.Context())
		if got.State != diagnostics.Pass || !strings.Contains(got.Evidence, ep.ID) || !strings.Contains(got.Evidence, at.Format(time.RFC3339)) {
			t.Errorf("want proof from the merged sample at %s, got %+v", at, got)
		}
	}
	check()
	if err := store.InsertEventsBatch([]storage.Event{
		sample(at.Add(time.Second), ""), sample(at.Add(2*time.Second), "0.0.0.0"), sample(at.Add(3*time.Second), "::"),
	}); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestSignedResponseTrustIsSeparateFromTelemetry(t *testing.T) {
	srv, store := setupTestServer(t)
	defer store.Close()
	srv.SetResponseEnabled(false)
	if got := srv.checkResponseTrust(t.Context()); got.State != diagnostics.Warn || !strings.Contains(got.Evidence, "off") {
		t.Fatalf("expected unsigned response warning: %+v", got)
	}
	keys, err := authorityOf(t, srv).auth.TrustKeys("default")
	if err != nil {
		t.Fatal(err)
	}
	signTrustBundle(t, srv, keys)
	if got := srv.checkResponseTrust(t.Context()); got.State != diagnostics.Pass || !strings.Contains(got.Evidence, "off") {
		t.Fatal("a signed bundle must not imply that evidence jobs are enabled")
	}
}
