package storage

import (
	"strings"
	"testing"
)

func TestEnrollmentProfileNativeFields(t *testing.T) {
	s := windowStore(t)
	for _, bad := range []string{"x\nkey_path=y", "x\ry", "x\x00y", "x\t", "x\u2028y", `x"y`, `x\y`, strings.Repeat("é", 32)} {
		for _, p := range []EnrollmentProfile{{Role: bad}, {LocationID: bad}, {EndpointID: bad}} {
			if _, _, err := s.CreateEnrollmentProfile(p, 0); err == nil {
				t.Errorf("accepted unsafe profile assignment %+v", p)
			}
		}
	}
	valid := strings.Repeat("a", 63)
	if err := s.CreateLocation(Location{ID: valid, TenantID: "default", Name: "Branch"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateEnrollmentProfile(EnrollmentProfile{Role: valid, LocationID: valid, EndpointID: valid}, 0); err != nil {
		t.Fatalf("63 bytes must fit the native fields: %v", err)
	}
}

func TestEnrollmentRechecksProfileBeforeIssuingCredential(t *testing.T) {
	s := windowStore(t)
	for _, change := range []string{"revoked_at = created_at", "used = max_uses", "role = char(10)", "max_uses = 0", "kind = 'campaign'"} {
		p, code, err := s.CreateEnrollmentProfile(EnrollmentProfile{EndpointID: "pinned"}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.CheckEnrollmentProfile(code, "linux"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec("UPDATE enrollment_profiles SET "+change+" WHERE id = ?", p.ID); err != nil {
			t.Fatal(err)
		}
		if _, credential, err := s.EnrollDevice(code, "linux", Endpoint{ID: "pinned"}); err == nil || credential != "" {
			t.Errorf("issued a credential after %s", change)
		}
	}
	if ep, err := s.GetEndpoint("pinned"); err != nil || ep != nil {
		t.Fatalf("unexpected pending endpoint: %+v, %v", ep, err)
	}
}
