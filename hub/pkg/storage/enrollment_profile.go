package storage

import (
	"cmp"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type EnrollmentProfile struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"` // invitation, campaign, deployment
	Platform   string     `json:"platform"`
	TenantID   string     `json:"tenant_id"`
	LocationID string     `json:"location_id"`
	Role       string     `json:"role"`
	EndpointID string     `json:"endpoint_id,omitempty"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	MaxUses    int        `json:"max_uses"` // zero means unlimited
	Used       int        `json:"used"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

const EnrollmentProfileTTL = 30 * time.Minute

func (p EnrollmentProfile) state(now time.Time) string {
	if p.RevokedAt != nil {
		return "revoked"
	}
	if !p.ExpiresAt.After(now) {
		return "expired"
	}
	if p.MaxUses > 0 && p.Used >= p.MaxUses {
		return "spent"
	}
	return "open"
}

var ErrEnrollmentConflict = errors.New("endpoint id already in use. Choose a different id or use a one-use invitation pinned to this client's endpoint")
var ErrEnrollmentAssignment = errors.New("enrollment client, location or role is no longer valid")

// EnrollmentCodeError is safe to show the installer, including when another
// redemption spends the last use while the certificate is being prepared.
type EnrollmentCodeError string

func (e EnrollmentCodeError) Error() string { return string(e) }

var enrollmentEndpointID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

func ValidEnrollmentEndpointID(id string) bool { return enrollmentEndpointID.MatchString(id) }

// Both native agents read single lines into 64-byte buffers. The Linux
// installer extracts JSON strings literally, so escaped values cannot round-trip.
func validateEnrollmentConfig(role, location string) error {
	for _, value := range []string{role, location} {
		if len(value) > 63 || !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 ||
			strings.ContainsAny(value, "\"\\<>&\u2028\u2029") {
			return errors.New("role and location must be single-line configuration values of at most 63 bytes without JSON escapes")
		}
	}
	return nil
}

func (p EnrollmentProfile) validateAssignment() error {
	if p.EndpointID != "" {
		if p.Kind != "invitation" || p.MaxUses != 1 {
			return errors.New("a reusable enrollment profile cannot pin every install to one endpoint id")
		}
		if !enrollmentEndpointID.MatchString(p.EndpointID) {
			return errors.New("endpoint id is invalid")
		}
	}
	return validateEnrollmentConfig(p.Role, p.LocationID)
}

func (s *Store) CreateEnrollmentProfile(p EnrollmentProfile, ttl time.Duration) (EnrollmentProfile, string, error) {
	if p.Kind == "" {
		p.Kind = "invitation"
	}
	p.Kind = strings.ToLower(strings.TrimSpace(p.Kind))
	if p.Kind != "invitation" && p.Kind != "campaign" && p.Kind != "deployment" {
		return EnrollmentProfile{}, "", errors.New("enrollment profile kind must be invitation, campaign, or deployment")
	}
	p.Platform = strings.ToLower(strings.TrimSpace(p.Platform))
	if p.Platform != "linux" && p.Platform != "windows" && p.Platform != "" {
		return EnrollmentProfile{}, "", errors.New("enrollment profile platform must be linux, windows, or empty")
	}
	p.TenantID = strings.TrimSpace(p.TenantID)
	if p.TenantID == "" {
		p.TenantID = "default"
	}
	if p.MaxUses < 0 {
		return EnrollmentProfile{}, "", errors.New("max uses cannot be negative")
	}
	if p.Kind == "invitation" {
		// An invitation is the one-use primitive. Campaigns deliberately use
		// zero for unlimited and deployment profiles remain persistent until
		// revoked, so an invitation can never be widened by a caller.
		p.MaxUses = 1
	}
	if err := p.validateAssignment(); err != nil {
		return EnrollmentProfile{}, "", err
	}
	p.Role = strings.TrimSpace(p.Role)
	p.LocationID = strings.TrimSpace(p.LocationID)
	if ttl <= 0 && p.Kind != "deployment" {
		ttl = EnrollmentProfileTTL
	}
	if ttl > 7*24*time.Hour {
		return EnrollmentProfile{}, "", errors.New("enrollment profile may not live longer than seven days")
	}
	var idRaw [16]byte
	var tokenRaw [32]byte
	if _, err := rand.Read(idRaw[:]); err != nil {
		return EnrollmentProfile{}, "", err
	}
	if _, err := rand.Read(tokenRaw[:]); err != nil {
		return EnrollmentProfile{}, "", err
	}
	p.ID = "enr_" + hex.EncodeToString(idRaw[:])
	code := "one_" + hex.EncodeToString(tokenRaw[:])
	p.CreatedAt = time.Now().UTC()
	if p.ExpiresAt.IsZero() {
		if p.Kind == "deployment" && ttl <= 0 {
			// SQLite keeps an expiry column for every profile. A persistent
			// deployment key uses the largest representable application time and
			// remains revocable by id; it is never treated as an expiring campaign.
			p.ExpiresAt = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
		} else {
			p.ExpiresAt = p.CreatedAt.Add(ttl)
		}
	}
	if !p.ExpiresAt.After(p.CreatedAt) {
		return EnrollmentProfile{}, "", errors.New("enrollment profile expiry must be in the future")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if p.EndpointID != "" {
		var owner, location string
		err := s.db.QueryRow("SELECT tenant_id,location_id FROM endpoints WHERE id = ?", p.EndpointID).Scan(&owner, &location)
		if err != nil && err != sql.ErrNoRows {
			return EnrollmentProfile{}, "", err
		}
		if err == nil && owner != p.TenantID {
			return EnrollmentProfile{}, "", ErrEnrollmentConflict
		}
		p.LocationID = cmp.Or(p.LocationID, location)
	}
	var name string
	err := s.db.QueryRow(enrollmentLocationSQL, p.TenantID, p.LocationID, p.LocationID).Scan(&p.LocationID, &name)
	if err == sql.ErrNoRows {
		return EnrollmentProfile{}, "", errors.New("Choose a location for this client or create one before issuing an installer.")
	}
	if err != nil {
		return EnrollmentProfile{}, "", err
	}
	if err := validateEnrollmentConfig(p.Role, p.LocationID); err != nil {
		return EnrollmentProfile{}, "", err
	}
	_, err = s.db.Exec(`INSERT INTO enrollment_profiles
		(id, kind, platform, tenant_id, location_id, role, endpoint_id, code_hash,
		 created_by, created_at, expires_at, max_uses, used)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		p.ID, p.Kind, p.Platform, p.TenantID, p.LocationID,
		p.Role, p.EndpointID, hashEnrollmentToken(code),
		strings.TrimSpace(p.CreatedBy), p.CreatedAt, p.ExpiresAt, p.MaxUses)
	if err != nil {
		return EnrollmentProfile{}, "", err
	}
	return p, code, nil
}

// CheckEnrollmentProfile lets the server prepare a certificate outside the
// write lock. Only the subsequent transaction authorizes its delivery.
func (s *Store) CheckEnrollmentProfile(code, platform string) (EnrollmentProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if strings.TrimSpace(code) == "" {
		return EnrollmentProfile{}, EnrollmentCodeError("enrollment code is required")
	}
	return checkEnrollmentProfile(s.db.QueryRow(`SELECT id, kind, platform, tenant_id, location_id, role,
		endpoint_id, created_by, created_at, expires_at, max_uses, used, revoked_at
		FROM enrollment_profiles WHERE code_hash = ?`, hashEnrollmentToken(strings.TrimSpace(code))), platform)
}

func checkEnrollmentProfile(row *sql.Row, platform string) (EnrollmentProfile, error) {
	var p EnrollmentProfile
	err := row.Scan(&p.ID, &p.Kind, &p.Platform, &p.TenantID, &p.LocationID, &p.Role,
		&p.EndpointID, &p.CreatedBy, &p.CreatedAt, &p.ExpiresAt, &p.MaxUses, &p.Used, &p.RevokedAt)
	if err == sql.ErrNoRows {
		return EnrollmentProfile{}, EnrollmentCodeError("enrollment code is invalid")
	}
	if err != nil {
		return EnrollmentProfile{}, err
	}
	switch p.state(time.Now().UTC()) {
	case "expired":
		return EnrollmentProfile{}, EnrollmentCodeError("enrollment code has expired")
	case "spent":
		return EnrollmentProfile{}, EnrollmentCodeError("enrollment code has already been used")
	case "revoked":
		return EnrollmentProfile{}, EnrollmentCodeError("enrollment code has been revoked")
	}
	platform = strings.ToLower(strings.TrimSpace(platform))
	if p.Platform != "" && p.Platform != platform {
		return EnrollmentProfile{}, EnrollmentCodeError(fmt.Sprintf("enrollment code is not valid for platform %q", platform))
	}
	if err := p.validateAssignment(); err != nil {
		return EnrollmentProfile{}, ErrEnrollmentAssignment
	}
	return p, nil
}

// EnrollDevice returns the effective assignment and the new credential together.
// Only the stored profile can authorize replacing an existing endpoint.
func (s *Store) EnrollDevice(code, platform string, ep Endpoint) (EnrollmentProfile, string, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return EnrollmentProfile{}, "", EnrollmentCodeError("enrollment code is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return EnrollmentProfile{}, "", err
	}
	defer tx.Rollback()
	// Take SQLite's writer lock before checking ownership. Validate the state
	// immediately before this use, rolling the increment back on any failure.
	p, err := checkEnrollmentProfile(tx.QueryRow(`UPDATE enrollment_profiles SET used = used + 1
		WHERE code_hash = ? RETURNING id, kind, platform, tenant_id, location_id, role,
		endpoint_id, created_by, created_at, expires_at, max_uses, used - 1, revoked_at`, hashEnrollmentToken(code)), platform)
	if err != nil {
		return EnrollmentProfile{}, "", err
	}
	p.Used++
	if err := registerEnrollment(tx, p, &ep); err != nil {
		return EnrollmentProfile{}, "", err
	}
	credential, _, err := issueDeviceCredential(tx, ep.ID)
	if err != nil {
		return EnrollmentProfile{}, "", err
	}
	p.Role, p.LocationID = ep.RoleTag, ep.LocationID
	if err := tx.Commit(); err != nil {
		return EnrollmentProfile{}, "", err
	}
	// A failed asset projection must not strand an already rotated credential.
	if err := s.upsertAssetFromEndpointLocked(ep); err != nil {
		log.Printf("projecting enrollment for %s onto the asset graph: %v", ep.ID, err)
	}
	return p, credential, nil
}

const enrollmentLocationSQL = `SELECT l.id, l.name FROM locations l JOIN tenants t ON t.id = l.tenant_id
		WHERE t.id = ? AND (? = '' OR l.id = ?) ORDER BY l.created_at, l.id LIMIT 1`

func registerEnrollment(tx *sql.Tx, p EnrollmentProfile, ep *Endpoint) error {
	if !enrollmentEndpointID.MatchString(ep.ID) || (p.EndpointID != "" && ep.ID != p.EndpointID) {
		return ErrEnrollmentAssignment
	}
	// GetEndpoint also accepts a hostname. Only an exact ID can authorize a
	// rotation, and the pin must come from the stored one-use invitation.
	var owner, role, location string
	err := tx.QueryRow(`SELECT tenant_id, role_tag, location_id FROM endpoints WHERE id = ?`, ep.ID).
		Scan(&owner, &role, &location)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil && (p.EndpointID != ep.ID || owner != p.TenantID) {
		return ErrEnrollmentConflict
	}
	ep.TenantID = p.TenantID
	ep.RoleTag = cmp.Or(p.Role, role, "workstation")
	ep.LocationID = cmp.Or(p.LocationID, location)
	err = tx.QueryRow(enrollmentLocationSQL,
		ep.TenantID, ep.LocationID, ep.LocationID).Scan(&ep.LocationID, &ep.LocationName)
	if err == sql.ErrNoRows {
		return ErrEnrollmentAssignment
	}
	if err != nil {
		return err
	}
	if validateEnrollmentConfig(ep.RoleTag, ep.LocationID) != nil {
		return ErrEnrollmentAssignment
	}
	ep.Presence = PresenceIntermittent
	if strings.EqualFold(ep.RoleTag, "server") {
		ep.Presence = PresenceAlwaysOn
	}
	ep.IP = canonicalAddress(ep.IP)
	ep.DriverVersion, ep.Status = "enrolling", "offline"
	ep.CreatedAt, ep.LastSeenAt = time.Now().UTC(), time.Time{}
	// Registration is not a heartbeat. Preserve existing observations and
	// operator settings, but don't present the new certificate as verified.
	_, err = tx.Exec(`INSERT INTO endpoints
		(id, tenant_id, location_id, location_name, hostname, os, ip, mac, role_tag,
		 driver_version, status, presence, created_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			location_id=excluded.location_id, location_name=excluded.location_name,
			hostname=excluded.hostname, os=excluded.os, role_tag=excluded.role_tag,
			ip=COALESCE(NULLIF(excluded.ip, ''), endpoints.ip),
			mac=COALESCE(NULLIF(excluded.mac, ''), endpoints.mac),
			driver_version=excluded.driver_version, status=excluded.status,
			last_seen_at=excluded.last_seen_at, cert_cn=''`,
		ep.ID, ep.TenantID, ep.LocationID, ep.LocationName, ep.Hostname, ep.OS, ep.IP, ep.MAC,
		ep.RoleTag, ep.DriverVersion, ep.Status, ep.Presence, ep.CreatedAt, ep.LastSeenAt)
	return err
}

func (s *Store) RevokeEnrollmentProfile(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE enrollment_profiles SET revoked_at = ?
		WHERE id = ? AND revoked_at IS NULL`, time.Now().UTC(), strings.TrimSpace(id))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) ListEnrollmentProfiles() ([]EnrollmentProfile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`SELECT id, kind, platform, tenant_id, location_id, role,
		endpoint_id, created_by, created_at, expires_at, max_uses, used, revoked_at
		FROM enrollment_profiles ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnrollmentProfile
	for rows.Next() {
		var p EnrollmentProfile
		var revoked sql.NullTime
		if err := rows.Scan(&p.ID, &p.Kind, &p.Platform, &p.TenantID, &p.LocationID,
			&p.Role, &p.EndpointID, &p.CreatedBy, &p.CreatedAt, &p.ExpiresAt,
			&p.MaxUses, &p.Used, &revoked); err != nil {
			return nil, err
		}
		if revoked.Valid {
			p.RevokedAt = &revoked.Time
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) initEnrollmentProfileSchema() error {
	_, err := s.db.Exec(`
	CREATE TABLE IF NOT EXISTS enrollment_profiles (
		id TEXT PRIMARY KEY,
		kind TEXT NOT NULL,
		platform TEXT NOT NULL DEFAULT '',
		tenant_id TEXT NOT NULL,
		location_id TEXT NOT NULL DEFAULT '',
		role TEXT NOT NULL DEFAULT '',
		endpoint_id TEXT NOT NULL DEFAULT '',
		code_hash TEXT NOT NULL UNIQUE,
		created_by TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		expires_at DATETIME NOT NULL,
		max_uses INTEGER NOT NULL DEFAULT 1,
		used INTEGER NOT NULL DEFAULT 0,
		revoked_at DATETIME
	);
	CREATE INDEX IF NOT EXISTS idx_enrollment_profiles_expiry ON enrollment_profiles(expires_at);
	`)
	return err
}
