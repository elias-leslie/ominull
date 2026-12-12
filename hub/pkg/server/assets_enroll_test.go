package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"ominull/hub/pkg/storage"
)

// A machine appears in the assets list as soon as its endpoint row exists: the
// console has no fallback that builds rows from the endpoint list.
func TestEnrolledEndpointIsAnAssetAtOnce(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()
	if err := store.UpsertEndpoint(storage.Endpoint{ID: "ep-new", TenantID: "default", Hostname: "new-box", OS: "Windows 11 Home", IP: "10.0.0.8", Status: "online", LastSeenAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/assets", nil)
	req.Header.Set("X-Role", "admin")
	w := httptest.NewRecorder()
	srv.handleAssets(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var rows []struct {
		ID              string `json:"id"`
		AgentEndpointID string `json:"agent_endpoint_id"`
		Hostname        string `json:"hostname"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.AgentEndpointID == "ep-new" && r.Hostname == "new-box" {
			return
		}
	}
	t.Fatalf("the new endpoint has no asset row: %s", w.Body.String())
}

// A login tied to a client sees that client's enrolled machines and nobody else's,
// whatever it asks for; a client with none gets an empty list, not an error.
func TestScopedLoginSeesItsOwnEnrolledMachines(t *testing.T) {
	t.Parallel()
	srv, store := setupTestServer(t)
	defer store.Close()
	for _, ep := range []storage.Endpoint{
		{ID: "ep-a", TenantID: "t-a", Hostname: "box-a", OS: "Linux", IP: "10.0.0.8", Status: "online"},
		{ID: "ep-b", TenantID: "t-b", Hostname: "box-b", OS: "Linux", IP: "10.0.0.9", Status: "online"},
	} {
		if err := store.UpsertEndpoint(ep); err != nil {
			t.Fatal(err)
		}
	}
	list := func(tenant string) []string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/assets?tenant_id=t-b", nil)
		req.Header.Set("X-Role", "operator")
		req.Header.Set("X-Tenant-ID", tenant)
		w := httptest.NewRecorder()
		srv.handleAssets(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		var rows []struct {
			AgentEndpointID string `json:"agent_endpoint_id"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.AgentEndpointID)
		}
		return got
	}
	if got := list("t-a"); len(got) != 1 || got[0] != "ep-a" {
		t.Fatalf("client t-a sees %v", got)
	}
	if got := list("t-empty"); len(got) != 0 {
		t.Fatalf("a client with no machines sees %v", got)
	}
}

func TestAssetProofFollowsHeartbeatNotEnrollmentOrLease(t *testing.T) {
	srv, store, credential := setupCertEndpoint(t, "device")
	defer store.Close()
	now := time.Now().UTC()
	const ip, mac = "10.0.4.7", "02:00:00:00:00:07"
	if err := store.UpsertEndpoint(storage.Endpoint{ID: "device", IP: ip, MAC: mac, Hostname: "pending",
		DriverVersion: "enrolling", Status: "offline", LastSeenAt: now}); err != nil {
		t.Fatal(err)
	}
	read := func() storage.Asset {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/assets", nil)
		req.Header.Set("X-API-Key", "mock_admin_token")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		var rows []storage.Asset
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &rows) != nil || len(rows) != 1 {
			t.Fatalf("asset list: %d %s", w.Code, w.Body.String())
		}
		return rows[0]
	}
	if a := read(); a.IdentityStatus != "enrolled" || a.AgentProof != "unknown" || a.AgentProofAt != nil {
		t.Fatalf("enrollment is not heartbeat evidence: %+v", a)
	}
	agentHeartbeat(t, srv, credential, "device", nil, false)
	if a := read(); a.IdentityStatus != "verified" || a.AgentProof != "credential_only" || a.AgentProofAt == nil {
		t.Fatalf("missing credential proof: %+v", a)
	}
	agentHeartbeat(t, srv, credential, "device", fakeAgentLeaf("device", now.Add(-time.Hour), now.Add(time.Hour)), false)
	seen := now.Add(-time.Hour)
	if err := store.UpsertAssetFromScan(ip, mac, "", "old-name", "", "", "HIGH", .8, []storage.AssetPort{{Port: 443}}, seen); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertAssetFromScan(ip, mac, "", "neighbor", "IoT/Network Device", "discovered", "CLEAN", .85, nil, now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Hour)
	if n, _, err := store.RecordRouterLeases("router", []storage.RouterLease{{IP: "10.0.4.8", MAC: mac, Hostname: "lease"}}, nil, later); err != nil || n != 1 {
		t.Fatalf("lease fixture: %d %v", n, err)
	}
	a := read()
	if a.AgentProof != "verified" || a.AgentProofAt == nil || !a.AgentProofAt.Before(later) || !a.LastSeenAt.Equal(later) ||
		a.PortsObservedIP != ip || a.AgentIP != ip || a.IP == ip || a.PortsObservedAt == nil || !a.PortsObservedAt.Equal(seen) || len(a.Ports) != 1 ||
		!a.Ports[0].ObservedAt.Equal(seen) || a.Ports[0].Source != "scan" || a.RiskScore != "HIGH" || a.OS != "" {
		t.Fatalf("mixed evidence: %+v", a)
	}
	for _, source := range []string{"router", "enrollment", "discovery", "scan"} {
		if !slices.Contains(a.Sources, source) {
			t.Fatalf("missing %s in %v", source, a.Sources)
		}
	}
}
