package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"ominull/hub/pkg/storage"
)

func enrollmentCodeFor(t *testing.T, store *storage.Store, p storage.EnrollmentProfile) string {
	t.Helper()
	_, code, err := store.CreateEnrollmentProfile(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func redeemForm(srv *Server, code, hostname, requested string) *httptest.ResponseRecorder {
	body := url.Values{"platform": {"linux"}, "code": {code}, "hostname": {hostname}, "endpoint_id": {requested}}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/redeem", strings.NewReader(body.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	return w
}

func TestEnrollmentConcurrentHostname(t *testing.T) {
	srv, store := setupTestServer(t)
	defer store.Close()
	code := enrollmentCodeFor(t, store, storage.EnrollmentProfile{Kind: "deployment"})
	results := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { results <- redeemForm(srv, code, "shared", "") }()
	}
	var success, conflict int
	var bundle map[string]string
	for range 2 {
		w := <-results
		switch w.Code {
		case http.StatusOK:
			success++
			if err := json.Unmarshal(w.Body.Bytes(), &bundle); err != nil {
				t.Fatal(err)
			}
		case http.StatusConflict:
			conflict++
		default:
			t.Errorf("unexpected HTTP %d", w.Code)
		}
	}
	if success != 1 || conflict != 1 {
		t.Errorf("got %d successes and %d conflicts, want one of each", success, conflict)
	}
	profiles, err := store.ListEnrollmentProfiles()
	if err != nil || len(profiles) != 1 || profiles[0].Used != 1 {
		t.Errorf("want one use: %+v, %v", profiles, err)
	}
	if bundle["endpoint_id"] != "linux-shared" || bundle["role_tag"] != "workstation" || bundle["location_id"] != "loc-home" {
		t.Error("bundle did not include the effective default assignment")
	}
	ep, err := store.GetEndpoint("linux-shared")
	if err != nil || ep == nil || ep.CertCN != "" || !ep.LastSeenAt.IsZero() || ep.Presence != storage.PresenceIntermittent {
		t.Errorf("expected pending enrollment without check-in or certificate proof: %+v, %v", ep, err)
	}
	if _, ok, err := store.VerifyDeviceCredential(bundle["device_credential"]); !ok || err != nil {
		t.Errorf("winning credential invalid: %v", err)
	}
}

func TestEnrollmentPinAndCollision(t *testing.T) {
	srv, store := setupTestServer(t)
	defer store.Close()
	if err := store.CreateLocation(storage.Location{TenantID: "t-01", ID: "branch", Name: "Branch"}); err != nil {
		t.Fatal(err)
	}
	const id = "linux-shared"
	// Mint the other client's invitation before the ID is taken.
	foreignPin := enrollmentCodeFor(t, store, storage.EnrollmentProfile{TenantID: "default", EndpointID: id})
	original := enrollmentCodeFor(t, store, storage.EnrollmentProfile{TenantID: "t-01", Role: "server"})
	first := redeemForTest(t, srv, original, "linux", "shared")
	if first["location_id"] != "branch" || first["role_tag"] != "server" {
		t.Error("missing client-specific defaults")
	}
	if w := postJSON(t, srv, "/api/v1/enrollment/profiles", `{"endpoint_id":"linux-shared"}`); w.Code != http.StatusBadRequest {
		t.Errorf("foreign pin creation HTTP %d", w.Code)
	}
	for _, code := range []string{foreignPin,
		enrollmentCodeFor(t, store, storage.EnrollmentProfile{TenantID: "t-01"}),
		enrollmentCodeFor(t, store, storage.EnrollmentProfile{Kind: "campaign"})} {
		if w := redeemForm(srv, code, "different", id); w.Code != http.StatusConflict {
			t.Errorf("colliding redemption HTTP %d", w.Code)
		}
	}
	old := first["device_credential"].(string)
	if _, ok, err := store.VerifyDeviceCredential(old); !ok || err != nil {
		t.Errorf("collision revoked the original credential: %v", err)
	}
	ep, err := store.GetEndpoint(id)
	if err != nil || ep == nil || ep.Hostname != "shared" || ep.TenantID != "t-01" || ep.Presence != storage.PresenceAlwaysOn {
		t.Errorf("collision changed the original endpoint: %+v, %v", ep, err)
	}
	pin := enrollmentCodeFor(t, store, storage.EnrollmentProfile{TenantID: "t-01", EndpointID: id})
	second := redeemForTest(t, srv, pin, "linux", "replacement")
	if second["endpoint_id"] != id || second["location_id"] != "branch" || second["role_tag"] != "server" {
		t.Error("re-enrollment lost its pinned id or assignment")
	}
	if _, ok, err := store.VerifyDeviceCredential(old); ok || err != nil {
		t.Errorf("old credential survived rotation: %v", err)
	}
	if auth, ok, err := store.VerifyDeviceCredential(second["device_credential"].(string)); !ok || err != nil || auth.TenantID != "t-01" || auth.EndpointID != id {
		t.Errorf("wrong replacement credential binding: %+v %v", auth, err)
	}
	if w := redeemForm(srv, pin, "replayed", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("replayed pin HTTP %d", w.Code)
	}
}

func TestEnrollmentFailedRotationRollsBack(t *testing.T) {
	srv, store := setupTestServer(t)
	defer store.Close()
	first := redeemForTest(t, srv, enrollmentCodeFor(t, store, storage.EnrollmentProfile{}), "linux", "original")
	pin := enrollmentCodeFor(t, store, storage.EnrollmentProfile{EndpointID: "linux-original", Role: "server"})
	if _, err := store.DB().Exec(`CREATE TRIGGER fail_rotation BEFORE INSERT ON device_credentials
		BEGIN SELECT RAISE(ABORT, 'fixture failure'); END`); err != nil {
		t.Fatal(err)
	}
	if w := redeemForm(srv, pin, "replacement", ""); w.Code != http.StatusInternalServerError {
		t.Fatalf("failed issuance HTTP %d", w.Code)
	}
	ep, err := store.GetEndpoint("linux-original")
	if err != nil || ep == nil || ep.Hostname != "original" || ep.RoleTag != "workstation" {
		t.Errorf("failed rotation changed endpoint: %+v %v", ep, err)
	}
	if _, ok, err := store.VerifyDeviceCredential(first["device_credential"].(string)); err != nil || !ok {
		t.Errorf("failed rotation revoked the original credential: %v", err)
	}
	if _, err := store.DB().Exec("DROP TRIGGER fail_rotation"); err != nil {
		t.Fatal(err)
	}
	if w := redeemForm(srv, pin, "replacement", ""); w.Code != http.StatusOK {
		t.Errorf("failed rotation spent the invitation, retry HTTP %d", w.Code)
	}
}
