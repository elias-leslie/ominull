// Package bootstrap generates unattended enrollment scripts for the retained
// Linux and Windows native packages.
package bootstrap

import (
	"encoding/base64"
	"strings"

	"ominull/hub/pkg/response"
)

// Options contains public installer parameters. EnrollmentCode is optional: an
// interactive script asks for it through the terminal, while a console-rendered
// script may carry it in the downloaded script body. It is never put in a URL,
// service argument, package property, or process argument.
type Options struct {
	HubURL         string
	CAPEM          []byte
	AgentVersion   string
	EnrollmentCode string
	// UseSystemCA is true when the hub URL is expected to use a public
	// certificate, such as an operator-supplied or a Cloudflare edge
	// certificate. Direct self-issued LAN deployments pin the Ominull CA.
	UseSystemCA bool
}

const releasePublicKeyPEM = response.ReleasePublicKeyPEM

// The package check both scripts run before installing anything: the package
// must verify against the release key the script embeds, the only root of
// trust. Tests cut each block out of a rendered script by its markers and run
// it alone.
const (
	VerifyBlockStart = "# >>> ominull-verify"
	VerifyBlockEnd   = "# <<< ominull-verify"
)

const bashVerify = `# >>> ominull-verify
# ominull_verify_package DIR PACKAGE: DIR holds PACKAGE, its .sig and release.pub
# (the embedded release key).
ominull_verify_package() {
    local dir="$1" pkg="$2"
    if openssl dgst -sha256 -verify "$dir/release.pub" -signature "$dir/$pkg.sig" "$dir/$pkg" >/dev/null 2>&1; then
        echo "[+] $pkg is signed by the release key."
        return 0
    fi
    echo "[-] $pkg is not signed by the release key. Refused." >&2
    return 1
}
# <<< ominull-verify`

const powershellVerify = `# >>> ominull-verify
# Confirm-OminullPackage: Dir holds Package and its .sig; ReleaseKeyPem is the
# embedded release key. CNG on Windows; ECParameters where CNG is missing.
function ConvertFrom-OminullDerSig([byte[]]$sigBytes) {
    if ($sigBytes.Length -lt 8 -or $sigBytes[0] -ne 0x30) { throw "invalid release signature" }
    $pos = 1
    if ($sigBytes[$pos] -ge 128) { $pos += 1 + ($sigBytes[$pos] -band 0x7f) } else { $pos += 1 }
    $parts = @()
    foreach ($n in 0, 1) {
        if ($pos + 2 -gt $sigBytes.Length -or $sigBytes[$pos] -ne 0x02) { throw "invalid release signature integer" }
        $len = [int]$sigBytes[$pos + 1]
        $pos += 2
        if ($len -lt 1 -or $pos + $len -gt $sigBytes.Length) { throw "invalid release signature integer" }
        $take = [Math]::Min($len, 32)
        $part = New-Object byte[] 32
        [Array]::Copy($sigBytes, $pos + $len - $take, $part, 32 - $take, $take)
        $parts += , $part
        $pos += $len
    }
    $raw = New-Object byte[] 64
    [Array]::Copy($parts[0], 0, $raw, 0, 32)
    [Array]::Copy($parts[1], 0, $raw, 32, 32)
    return , $raw
}
function Test-OminullP256([byte[]]$XY, [byte[]]$Data, [byte[]]$DerSig) {
    $ecdsa = $null
    $cngKey = $null
    try {
        $raw = ConvertFrom-OminullDerSig $DerSig
        $hash = [System.Security.Cryptography.SHA256]::Create().ComputeHash($Data)
        try {
            $blob = New-Object byte[] 72
            $blob[0] = 0x45; $blob[1] = 0x43; $blob[2] = 0x53; $blob[3] = 0x31; $blob[4] = 32
            [Array]::Copy($XY, 0, $blob, 8, 64)
            $cngKey = [System.Security.Cryptography.CngKey]::Import($blob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
            $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($cngKey)
        } catch {
            $p = New-Object System.Security.Cryptography.ECParameters
            $p.Curve = [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256
            $q = New-Object System.Security.Cryptography.ECPoint
            $q.X = [byte[]]$XY[0..31]
            $q.Y = [byte[]]$XY[32..63]
            $p.Q = $q
            $ecdsa = [System.Security.Cryptography.ECDsa]::Create($p)
        }
        return [bool]$ecdsa.VerifyHash($hash, $raw)
    } catch {
        return $false
    } finally {
        if ($ecdsa) { $ecdsa.Dispose() }
        if ($cngKey) { $cngKey.Dispose() }
    }
}
function Confirm-OminullPackage([string]$Dir, [string]$Package, [string]$ReleaseKeyPem) {
    $spki = [Convert]::FromBase64String(($ReleaseKeyPem -replace '-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s', ''))
    if ($spki.Length -lt 65 -or $spki[$spki.Length - 65] -ne 0x04) { throw "invalid pinned release public key" }
    $releaseXY = New-Object byte[] 64
    [Array]::Copy($spki, $spki.Length - 64, $releaseXY, 0, 64)
    $pkgPath = Join-Path $Dir $Package
    $data = [IO.File]::ReadAllBytes($pkgPath)
    $sig = [IO.File]::ReadAllBytes("$pkgPath.sig")
    if (Test-OminullP256 $releaseXY $data $sig) {
        Write-Host "[+] $Package is signed by the release key."
        return $true
    }
    Write-Host "[-] $Package is not signed by the release key. Refused."
    return $false
}
# <<< ominull-verify`

func (o Options) normalized() Options {
	if o.AgentVersion == "" {
		o.AgentVersion = "0.0.0"
	}
	o.HubURL = strings.TrimRight(strings.TrimSpace(o.HubURL), "/")
	return o
}

func bashQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", "'\"'\"'") + "'"
}

func powershellQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", "''") + "'"
}

func render(t string, values map[string]string) string {
	for key, value := range values {
		t = strings.ReplaceAll(t, "__"+key+"__", value)
	}
	return strings.TrimSpace(t)
}

func codeBash(o Options) string {
	if o.EnrollmentCode != "" {
		return "ENROLLMENT_CODE=" + bashQuote(o.EnrollmentCode)
	}
	return `if [ -n "${OMINULL_ENROLLMENT_CODE_FILE:-}" ]; then
    ENROLLMENT_CODE=$(cat -- "$OMINULL_ENROLLMENT_CODE_FILE")
elif [ -n "${OMINULL_ENROLLMENT_CODE:-}" ]; then
    ENROLLMENT_CODE=$OMINULL_ENROLLMENT_CODE
else
    read -r -s -p "Ominull enrollment code: " ENROLLMENT_CODE < /dev/tty
    printf '\n'
fi
ENROLLMENT_CODE=$(printf '%s' "$ENROLLMENT_CODE" | tr -d '\r\n[:space:]')
[ -n "$ENROLLMENT_CODE" ] || { echo "[-] Enrollment code is required." >&2; exit 1; }`
}

// GenerateBash installs the signed native .deb, redeems a body-only enrollment
// code, and asks the package-installed binary to write protected configuration.
func GenerateBash(o Options) string {
	o = o.normalized()
	template := `#!/bin/bash
set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
    echo "[-] Run this installer as root (the one-line form uses sudo)." >&2
    exit 1
fi
for tool in curl openssl dpkg sha256sum base64 awk sed hostname; do
    command -v "$tool" >/dev/null || { echo "[-] Missing required tool: $tool" >&2; exit 1; }
done

HUB_URL=__HUB_URL__
VERSION=__VERSION__
USE_SYSTEM_CA=__USE_SYSTEM_CA__
PACKAGE="ominull-agent_${VERSION}_amd64.deb"
TMP=$(mktemp -d /tmp/ominull-bootstrap.XXXXXX)
trap 'rm -rf "$TMP"' EXIT

` + codeBash(o) + `

` + bashVerify + `

if [[ "$HUB_URL" == https://* ]]; then
    CURL_TLS=()
    PIN_HUB_CA=1
    if [ "$USE_SYSTEM_CA" = 1 ]; then
        PIN_HUB_CA=0
        echo "[+] Using the operating system's public certificate trust."
    else
        printf '%s' '__CA_BASE64__' | base64 -d > "$TMP/ca.crt"
        CURL_TLS=(--cacert "$TMP/ca.crt")
        openssl x509 -in "$TMP/ca.crt" -noout -subject >/dev/null
    fi
else
    echo "[-] Enrollment requires an https hub URL." >&2
    exit 1
fi

echo "[+] Fetching native package $PACKAGE."
curl -fsS --max-time 60 "${CURL_TLS[@]}" "$HUB_URL/download/$PACKAGE" -o "$TMP/$PACKAGE"
curl -fsS --max-time 30 "${CURL_TLS[@]}" "$HUB_URL/download/$PACKAGE.sig" -o "$TMP/$PACKAGE.sig"
curl -fsS --max-time 30 "${CURL_TLS[@]}" "$HUB_URL/download/$PACKAGE.sha256" -o "$TMP/$PACKAGE.sha256"
expected=$(awk 'NF { print $1; exit }' "$TMP/$PACKAGE.sha256")
actual=$(sha256sum "$TMP/$PACKAGE" | awk '{ print $1 }')
[ "$expected" = "$actual" ] || { echo "[-] Native package digest mismatch." >&2; exit 1; }
cat > "$TMP/release.pub" <<'OMINULL_RELEASE_KEY'
__PUBLIC_KEY__OMINULL_RELEASE_KEY
ominull_verify_package "$TMP" "$PACKAGE" || exit 1

echo "[+] Installing the verified Debian package."
if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends install "$TMP/$PACKAGE" </dev/null
else
    dpkg -i "$TMP/$PACKAGE" </dev/null
fi

echo "[+] Redeeming the enrollment code."
form=$(printf 'code=%s&platform=linux&hostname=%s' "$ENROLLMENT_CODE" "$(hostname)")
bundle=$(printf '%s' "$form" | curl -fsS --max-time 30 "${CURL_TLS[@]}" -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @- "$HUB_URL/api/v1/enrollment/redeem")
json_field() { sed -n 's/.*"'"$1"'":"\([^"]*\)".*/\1/p'; }
device_credential=$(printf '%s' "$bundle" | json_field device_credential)
endpoint_id=$(printf '%s' "$bundle" | json_field endpoint_id)
agent_hub_url=$(printf '%s' "$bundle" | json_field agent_hub_url)
role=$(printf '%s' "$bundle" | json_field role_tag)
location=$(printf '%s' "$bundle" | json_field location_id)
[ -n "$device_credential" ] && [ -n "$endpoint_id" ] || { echo "[-] Hub returned no device identity." >&2; exit 1; }
printf '%s' "$bundle" | json_field cert_pem | base64 -d > "$TMP/client.crt"
printf '%s' "$bundle" | json_field key_pem | base64 -d > "$TMP/client.key"
openssl x509 -in "$TMP/client.crt" -noout -subject >/dev/null

cat <<CONF | /opt/ominull/bin/ominulld --configure-stdin
hub_url=$agent_hub_url
device_credential=$device_credential
endpoint_id=$endpoint_id
role_tag=$role
location_id=$location
ca_source=$TMP/ca.crt
pin_hub_ca=$PIN_HUB_CA
client_cert_source=$TMP/client.crt
client_key_source=$TMP/client.key
CONF

systemctl --no-ask-password restart ominull-agent.service
systemctl is-active --quiet ominull-agent.service
echo "[+] Ominull Linux agent installed, enrolled, and started from $PACKAGE."
`
	return render(template, map[string]string{
		"HUB_URL":   bashQuote(o.HubURL),
		"CA_BASE64": base64.StdEncoding.EncodeToString(o.CAPEM),
		"VERSION":   bashQuote(o.AgentVersion),
		"USE_SYSTEM_CA": func() string {
			if o.UseSystemCA {
				return "1"
			}
			return "0"
		}(),
		"PUBLIC_KEY": releasePublicKeyPEM,
	})
}

func codePowerShell(o Options) string {
	if o.EnrollmentCode != "" {
		return "$EnrollmentCode = " + powershellQuote(o.EnrollmentCode)
	}
	return `$EnrollmentCode = $null
if ($env:OMINULL_ENROLLMENT_CODE_FILE) {
    $EnrollmentCode = (Get-Content -LiteralPath $env:OMINULL_ENROLLMENT_CODE_FILE -Raw).Trim()
} elseif ($env:OMINULL_ENROLLMENT_CODE) {
    $EnrollmentCode = $env:OMINULL_ENROLLMENT_CODE.Trim()
} else {
    $EnrollmentCode = (Read-Host "Ominull enrollment code").Trim()
}
if (-not $EnrollmentCode) { throw "Enrollment code is required." }`
}

// GeneratePowerShell installs the signed native MSI and configures the package
// through its stdin enrollment writer. It contains no Cloudflare service-token
// headers and never places the device credential in an MSI property or service
// argument.
func GeneratePowerShell(o Options) string {
	o = o.normalized()
	template := `# Ominull Windows native-package bootstrap
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this installer from an elevated PowerShell." }
$HubURL = __HUB_URL__
if ($HubURL -notlike 'https://*') { throw "Enrollment requires an HTTPS hub URL." }
$Version = __VERSION__
$UseSystemCA = __USE_SYSTEM_CA__
$Package = "ominull-agent-windows-$Version.msi"
$Temp = Join-Path $env:TEMP ("ominull-bootstrap-" + [Guid]::NewGuid().ToString("N"))
` + codePowerShell(o) + `
` + powershellVerify + `
try {
    New-Item -ItemType Directory -Path $Temp | Out-Null
    $ca = Join-Path $Temp "ca.crt"
    $CurlTLS = @()
    $PinHubCA = 1
    $msi = Join-Path $Temp $Package
    $digest = "$msi.sha256"
    if ($UseSystemCA) {
        $PinHubCA = 0
        Write-Host "[+] Using the operating system's public certificate trust."
    } else {
        [IO.File]::WriteAllBytes($ca, [Convert]::FromBase64String('__CA_BASE64__'))
        $CurlTLS = @('--cacert', $ca, '--ssl-no-revoke')
    }
    foreach ($part in @($Package, "$Package.sig", "$Package.sha256")) {
        curl.exe @CurlTLS -fsS --max-time 60 "$HubURL/download/$part" -o (Join-Path $Temp $part)
        if ($LASTEXITCODE -ne 0) { throw "Download failed for $part. Check the agent URL and package availability." }
    }
    $expected = (Get-Content -LiteralPath $digest | Where-Object { $_.Trim() } | Select-Object -First 1).Split()[0]
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $msi).Hash.ToLowerInvariant()
    if ($expected.ToLowerInvariant() -ne $actual) { throw "native package digest mismatch" }
    $publicKeyPem = @'
__PUBLIC_KEY__'@
    if (-not (Confirm-OminullPackage -Dir $Temp -Package $Package -ReleaseKeyPem $publicKeyPem)) { throw "native package signature mismatch" }
    if ($PinHubCA) {
        certutil.exe -addstore -f Root $ca | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not install the Ominull CA." }
    }
    Write-Host "[+] Installing through Windows Installer."
    $install = Start-Process msiexec.exe -ArgumentList @('/i', ('"' + $msi + '"'), '/qn', '/norestart', 'REBOOT=ReallySuppress') -Wait -PassThru
    if ($install.ExitCode -ne 0 -and $install.ExitCode -ne 3010) { throw "MSI failed with exit code $($install.ExitCode)" }

    # Windows Installer can report success while retaining an older local file.
    $agent = Join-Path $env:ProgramFiles "Ominull\ominulld.exe"
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $installer.OpenDatabase($msi, 0)
    $view = $expectedFile = $null
    try {
        $view = $db.OpenView("SELECT HashPart1, HashPart2, HashPart3, HashPart4 FROM MsiFileHash WHERE File_ = 'AgentExe'")
        $view.Execute()
        $expectedFile = $view.Fetch()
        $actualFile = $installer.FileHash($agent, 0)
        foreach ($i in 1..4) {
            if (!$expectedFile -or $actualFile.IntegerData($i) -ne $expectedFile.IntegerData($i)) {
                throw "The installed agent differs from the signed package. Repair the install before enrollment."
            }
        }
    } finally {
        foreach ($item in @($expectedFile, $view, $db)) {
            if ($item) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($item) }
        }
    }

    $form = "code=$([uri]::EscapeDataString($EnrollmentCode))&platform=windows&hostname=$([uri]::EscapeDataString($env:COMPUTERNAME))"
    $response = $form | curl.exe @CurlTLS -fsS --max-time 30 -H "Content-Type: application/x-www-form-urlencoded" --data-binary '@-' "$HubURL/api/v1/enrollment/redeem"
    if ($LASTEXITCODE -ne 0) { throw "Enrollment failed. Check the invitation and the agent URL." }
    $bundle = $response | ConvertFrom-Json
    if (-not $bundle.device_credential -or -not $bundle.pfx_base64) { throw "hub returned no device identity" }
    $pfx = Join-Path $Temp "client.pfx"
    [IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($bundle.pfx_base64))
    $caSource = if ($PinHubCA -eq 1) { $ca } else { "" }
    $config = @"
hub_url=$($bundle.agent_hub_url)
device_credential=$($bundle.device_credential)
endpoint_id=$($bundle.endpoint_id)
role_tag=$($bundle.role_tag)
location_id=$($bundle.location_id)
ca_source=$caSource
pin_hub_ca=$PinHubCA
client_pfx_source=$pfx
"@
    $config | & $agent --configure-stdin
    if ($LASTEXITCODE -ne 0) { throw "agent configuration failed with exit code $LASTEXITCODE" }
    if ((Get-Service -Name ominulld).Status -eq 'Running') {
        Restart-Service -Name ominulld -Force
    } else {
        Start-Service -Name ominulld
    }
    if ((Get-Service -Name ominulld).Status -ne 'Running') { throw "The Ominull service did not start." }
    Write-Host "[+] Ominull Windows agent installed, enrolled, and started from $Package."
} finally {
    Remove-Item -LiteralPath $Temp -Recurse -Force -ErrorAction SilentlyContinue
}
`
	return render(template, map[string]string{
		"HUB_URL":   powershellQuote(o.HubURL),
		"CA_BASE64": base64.StdEncoding.EncodeToString(o.CAPEM),
		"VERSION":   powershellQuote(o.AgentVersion),
		"USE_SYSTEM_CA": func() string {
			if o.UseSystemCA {
				return "$true"
			}
			return "$false"
		}(),
		"PUBLIC_KEY": releasePublicKeyPEM,
	})
}
