package storage

import "testing"

func TestEnrollmentUpsertProtectsOwnerAndSoftware(t *testing.T) {
	s := windowStore(t)
	if err := s.CreateTenant(Tenant{ID: "other", Name: "Other"}); err != nil {
		t.Fatal(err)
	}
	for _, os := range []string{"Windows", "Linux"} {
		ep := Endpoint{ID: os, Hostname: "original", OS: os, TenantID: "default"}
		check := func(software string) {
			t.Helper()
			got, err := s.GetEndpoint(ep.ID)
			if err != nil || got == nil || got.TenantID != "default" || got.Hostname != "original" || got.InstalledSoftware != software {
				t.Errorf("%s ownership, hostname or software changed, want software %q: %+v, %v", os, software, got, err)
			}
		}
		for _, step := range []struct{ report, want string }{
			{"", ""}, {"observed package", "observed package"}, {"", "observed package"},
		} {
			ep.InstalledSoftware = step.report
			if err := s.UpsertEndpoint(ep); err != nil {
				t.Fatal(err)
			}
			check(step.want)
		}
		ep.TenantID, ep.Hostname = "other", "different"
		if err := s.UpsertEndpoint(ep); err == nil {
			t.Error("accepted another client writing the same id")
		}
		check("observed package")
	}
}

func TestEnrollmentExactIDTakesPrecedenceOverHostname(t *testing.T) {
	s := windowStore(t)
	for _, ep := range []Endpoint{{ID: "first", Hostname: "linux-branch"}, {ID: "linux-branch", Hostname: "branch"}} {
		if err := s.UpsertEndpoint(ep); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"linux-branch", "branch"} {
		if ep, err := s.GetEndpoint(key); err != nil || ep == nil || ep.ID != "linux-branch" {
			t.Fatalf("lookup %q: %+v, %v", key, ep, err)
		}
	}
}
