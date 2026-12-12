package bootstrap

import (
	"strings"
	"testing"
)

func TestGeneratedBashSelectsPinnedOrSystemTrust(t *testing.T) {
	for _, test := range []struct {
		name       string
		useSystem  bool
		marker     string
		pinSetting string
	}{
		{name: "self-issued", marker: "USE_SYSTEM_CA=0", pinSetting: "pin_hub_ca=$PIN_HUB_CA"},
		{name: "public", useSystem: true, marker: "USE_SYSTEM_CA=1", pinSetting: "pin_hub_ca=$PIN_HUB_CA"},
	} {
		t.Run(test.name, func(t *testing.T) {
			script := GenerateBash(Options{HubURL: "https://hub.example.invalid", UseSystemCA: test.useSystem})
			if !strings.Contains(script, test.marker) || !strings.Contains(script, test.pinSetting) {
				t.Fatalf("trust mode was not rendered: marker=%q pin=%q", test.marker, test.pinSetting)
			}
			if strings.Contains(script, "__USE_SYSTEM_CA__") || strings.Contains(script, "__HUB_URL__") {
				t.Fatal("generated script contains an unresolved template marker")
			}
		})
	}
}

func TestGeneratedPowerShellSelectsPinnedOrSystemTrust(t *testing.T) {
	script := GeneratePowerShell(Options{HubURL: "https://hub.example.invalid", UseSystemCA: true})
	install := strings.Index(script, "Start-Process msiexec.exe")
	verify := strings.Index(script, "FileHash($agent, 0)")
	redeem := strings.Index(script, "/api/v1/enrollment/redeem")
	if install < 0 || verify <= install || redeem <= verify {
		t.Fatal("check the installed agent against the signed MSI before spending the invitation")
	}
	for _, marker := range []string{"$UseSystemCA = $true", "curl.exe @CurlTLS", "pin_hub_ca=$PinHubCA", "ca_source=$caSource"} {
		if !strings.Contains(script, marker) {
			t.Fatalf("generated PowerShell script lacks %q", marker)
		}
	}
	if strings.Contains(script, "bundle.json") || !strings.Contains(script, "$response | ConvertFrom-Json") {
		t.Fatal("keep the redemption response in memory")
	}
	if strings.Contains(script, "__USE_SYSTEM_CA__") {
		t.Fatal("generated PowerShell script contains an unresolved template marker")
	}
}
