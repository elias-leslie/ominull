package storage

import (
	"database/sql"
	"strings"
	"time"
)

// Agent client certificates are issued for one year (pki.ClientCertLifetime)
// at enrolment. Before 1.8.104 nothing renewed them, so a whole fleet enrolled
// in the same week would lose mTLS in the same week a year later. The hub now
// remembers, per endpoint, the certificate it last saw on a verified handshake
// and whether a renewal was asked for or offered, and hands a renewal-capable
// agent a fresh certificate in its heartbeat reply well before expiry
// (server/agent_cert.go).
//
// Times are stored as RFC 3339 text and compared in Go: SQLite's datetime
// functions do not reliably parse the driver's own time strings.

// AgentCertState is what the hub knows about one endpoint's client certificate.
type AgentCertState struct {
	EndpointID string
	// NotAfter and Serial describe the certificate the endpoint last presented
	// on a verified handshake; SeenAt is when. Zero when it never presented one
	// since the hub started recording (1.8.104).
	NotAfter time.Time
	Serial   string
	SeenAt   time.Time
	// A credential-only heartbeat does not replace the last verified leaf.
	// Capability is unknown for observations made before it was recorded.
	CredentialOnlyAt time.Time
	IssuedAt         time.Time
	RenewalCapable   *bool
	// RenewRequestedAt is an operator's request to replace the certificate now
	// rather than at the renewal window. It is satisfied once the endpoint
	// presents a certificate issued after it.
	RenewRequestedAt time.Time
	// OfferedAt is the last time a renewed certificate went out in a heartbeat
	// reply. A reply can be lost, so the offer is repeated, but not on every
	// beat (key generation is not free).
	OfferedAt time.Time
}

// HeartbeatProof binds the observation to this exact endpoint check-in.
// Enrollment itself writes both last_seen_at and cert_cn. Neither proves
// that a device connected, and older proof cannot cover a later check-in.
func (st AgentCertState) HeartbeatProof(ep Endpoint) string {
	if ep.DriverVersion != "enrolling" && !ep.LastSeenAt.IsZero() && st.EndpointID == ep.ID {
		if ep.LastSeenAt.Equal(st.SeenAt) {
			return "verified"
		}
		if ep.LastSeenAt.Equal(st.CredentialOnlyAt) {
			return "credential_only"
		}
	}
	return "unknown"
}

func (s *Store) initAgentCertSchema() error {
	_, err := s.db.Exec(`
	CREATE TABLE IF NOT EXISTS endpoint_certificates (
		endpoint_id TEXT PRIMARY KEY,
		not_after TEXT NOT NULL DEFAULT '',
		serial TEXT NOT NULL DEFAULT '',
		seen_at TEXT NOT NULL DEFAULT '',
		renew_requested_at TEXT NOT NULL DEFAULT '',
		offered_at TEXT NOT NULL DEFAULT ''
	)`)
	if err != nil {
		return err
	}
	for _, column := range []string{"credential_only_at TEXT NOT NULL DEFAULT ''", "issued_at TEXT NOT NULL DEFAULT ''", "renewal_capable INTEGER"} {
		if err := runAdditiveMigration(s.db, "ALTER TABLE endpoint_certificates ADD COLUMN "+column); err != nil {
			return err
		}
	}
	return nil
}

func formatCertTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseCertTime(v string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(v))
	if err != nil {
		return time.Time{}
	}
	return t
}

// RecordAgentCertSeen imports a verified observation without capability or issue time.
func (s *Store) RecordAgentCertSeen(endpointID string, notAfter time.Time, serial string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recordAgentCertSeenLocked(AgentCertState{EndpointID: endpointID, NotAfter: notAfter, Serial: serial, SeenAt: at})
}

// RecordAgentCertHeartbeat stores the authenticated heartbeat evidence
// independently of requests and offers. Concurrent replies can finish out of order.
func (s *Store) RecordAgentCertHeartbeat(st AgentCertState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var last time.Time
	if err := s.db.QueryRow("SELECT last_seen_at FROM endpoints WHERE id=?", st.EndpointID).Scan(&last); err != nil {
		return err
	}
	if last.IsZero() || (!last.Equal(st.SeenAt) && !last.Equal(st.CredentialOnlyAt)) {
		return nil
	}
	if !st.SeenAt.IsZero() {
		return s.recordAgentCertSeenLocked(st)
	}
	_, err := s.db.Exec(`INSERT INTO endpoint_certificates (endpoint_id, credential_only_at, renewal_capable) VALUES (?, ?, ?)
		ON CONFLICT(endpoint_id) DO UPDATE SET (credential_only_at, renewal_capable) = (excluded.credential_only_at, excluded.renewal_capable)`,
		st.EndpointID, formatCertTime(st.CredentialOnlyAt), st.RenewalCapable)
	return err
}

func (s *Store) recordAgentCertSeenLocked(st AgentCertState) error {
	_, err := s.db.Exec(`INSERT INTO endpoint_certificates (endpoint_id, not_after, serial, seen_at, issued_at, renewal_capable) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(endpoint_id) DO UPDATE SET not_after = excluded.not_after, serial = excluded.serial, seen_at = excluded.seen_at,
			issued_at=excluded.issued_at, renewal_capable=excluded.renewal_capable`,
		st.EndpointID, formatCertTime(st.NotAfter), st.Serial, formatCertTime(st.SeenAt), formatCertTime(st.IssuedAt), st.RenewalCapable)
	return err
}

// RequestAgentCertRenewal asks for the endpoint's certificate to be replaced
// on its next heartbeat, whatever its expiry.
func (s *Store) RequestAgentCertRenewal(endpointID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO endpoint_certificates (endpoint_id, renew_requested_at) VALUES (?, ?)
		ON CONFLICT(endpoint_id) DO UPDATE SET renew_requested_at = excluded.renew_requested_at, offered_at = ''`,
		endpointID, formatCertTime(at))
	return err
}

// MarkAgentCertOffered records that a renewed certificate went out.
func (s *Store) MarkAgentCertOffered(endpointID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO endpoint_certificates (endpoint_id, offered_at) VALUES (?, ?)
		ON CONFLICT(endpoint_id) DO UPDATE SET offered_at = excluded.offered_at`,
		endpointID, formatCertTime(at))
	return err
}

// GetAgentCertState returns the endpoint's row, or a zero state naming it.
func (s *Store) GetAgentCertState(endpointID string) (AgentCertState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, err := scanAgentCert(s.db.QueryRow(`SELECT endpoint_id, not_after, serial, seen_at, renew_requested_at, offered_at, credential_only_at, issued_at, renewal_capable
		FROM endpoint_certificates WHERE endpoint_id = ?`, endpointID))
	if err == sql.ErrNoRows {
		return AgentCertState{EndpointID: endpointID}, nil
	}
	return st, err
}

// ListAgentCertStates returns every endpoint's row.
func (s *Store) ListAgentCertStates() ([]AgentCertState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query(`SELECT endpoint_id, not_after, serial, seen_at, renew_requested_at, offered_at, credential_only_at, issued_at, renewal_capable
		FROM endpoint_certificates ORDER BY endpoint_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentCertState
	for rows.Next() {
		st, err := scanAgentCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func scanAgentCert(row interface{ Scan(...any) error }) (AgentCertState, error) {
	var st AgentCertState
	var notAfter, seen, requested, offered, credentialOnly, issued string
	if err := row.Scan(&st.EndpointID, &notAfter, &st.Serial, &seen, &requested, &offered, &credentialOnly, &issued, &st.RenewalCapable); err != nil {
		return AgentCertState{}, err
	}
	st.NotAfter, st.SeenAt = parseCertTime(notAfter), parseCertTime(seen)
	st.RenewRequestedAt, st.OfferedAt = parseCertTime(requested), parseCertTime(offered)
	st.CredentialOnlyAt, st.IssuedAt = parseCertTime(credentialOnly), parseCertTime(issued)
	return st, nil
}
