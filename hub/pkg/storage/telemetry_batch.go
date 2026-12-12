package storage

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// RecordNetworkCommsBatch writes profiles alone for compatibility callers.
// Telemetry ingestion writes the same projection together with the flows.
func (s *Store) RecordNetworkCommsBatch(events []Event, hostname, locationID string) error {
	if len(events) == 0 {
		return nil
	}

	ephemeralFrom := s.GetDetectionTuning().EphemeralPortFrom
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin communication batch: %w", err)
	}
	defer tx.Rollback()

	if err := writeCommunicationProfiles(tx, events, hostname, locationID, ephemeralFrom); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit communication batch: %w", err)
	}
	return nil
}

type profileKey struct {
	endpoint, path, peer, direction string
	service                         flowPort
	protocol                        uint8
	servedTenant, domain, sni       string
}

type profileTotals struct {
	sample         *Event
	first, last    time.Time
	count, in, out int64
	domain         string
}

// Keep existing client and loopback IDs. A served profile also distinguishes
// the reported direction and names even when its peer uses the same port.
func (k profileKey) id() string {
	key := fmt.Sprintf("%q|%q|%q|%d|%q|%d", k.endpoint, k.path, k.peer, k.service.port, k.direction, k.protocol)
	if k.service.served {
		key += fmt.Sprintf("|served|%q|%q|%q", k.servedTenant, k.domain, k.sni)
	}
	return fmt.Sprintf("v2:%x", sha256.Sum256([]byte(key)))
}

// One upsert per profile per upload. A busy service can report many
// different client sockets for the same peer in a single batch.
func communicationProfiles(events []Event, ephemeralFrom int) map[profileKey]*profileTotals {
	profiles := make(map[profileKey]*profileTotals)
	for i := range events {
		ev := &events[i]
		key := profileKey{
			endpoint: ev.EndpointID, path: strings.ReplaceAll(ev.ProcessPath, "\\", "/"),
			peer: canonicalAddress(ev.DstIP), direction: ev.Direction, protocol: ev.Protocol,
			service: conversationPort(ev.SrcPort, ev.DstPort, ephemeralFrom),
		}
		if key.direction == "" {
			key.direction = "OUTBOUND"
		}
		if IsLocalFlow(*ev) {
			key.service = flowPort{port: servicePort(ev.SrcPort, ev.DstPort)}
		} else if key.service.served {
			key.servedTenant, key.domain, key.sni = ev.TenantID, ev.Domain, ev.SNI
		}
		p := profiles[key]
		at := ev.Timestamp.UTC()
		if p == nil {
			p = &profileTotals{sample: ev, first: at, last: at}
			profiles[key] = p
		}
		if at.Before(p.first) {
			p.first = at
		}
		if at.After(p.last) {
			p.last = at
		}
		p.count++
		p.in += ev.BytesIn
		p.out += ev.BytesOut
		if ev.Domain != "" {
			p.domain = ev.Domain
		}
	}
	return profiles
}

func writeCommunicationProfiles(tx *sql.Tx, events []Event, hostname, locationID string, ephemeralFrom int) error {
	stmt, err := tx.Prepare(`
		INSERT INTO comm_profiles (id, tenant_id, location_id, endpoint_id, hostname, process_name, process_path, dst_ip, dst_port, protocol, direction, country, first_seen, last_seen, event_count, total_bytes_in, total_bytes_out, is_baseline, domain)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
		ON CONFLICT(id) DO UPDATE SET
			first_seen=MIN(comm_profiles.first_seen, excluded.first_seen),
			last_seen=MAX(comm_profiles.last_seen, excluded.last_seen),
			event_count=comm_profiles.event_count + excluded.event_count,
			total_bytes_in=comm_profiles.total_bytes_in + excluded.total_bytes_in,
			total_bytes_out=comm_profiles.total_bytes_out + excluded.total_bytes_out,
			domain=CASE WHEN excluded.domain != '' THEN excluded.domain ELSE comm_profiles.domain END
	`)
	if err != nil {
		return fmt.Errorf("prepare communication batch: %w", err)
	}
	defer stmt.Close()

	if locationID == "" {
		locationID = "loc-home"
	}
	for k, p := range communicationProfiles(events, ephemeralFrom) {
		ev := p.sample
		procName := filepath.Base(k.path)
		if procName == "." || procName == "/" || procName == "\\" || procName == "" {
			procName = "unknown"
		}
		country := ev.Country
		if country == "" {
			country = CountryUnknown
		}
		direction := k.direction
		if k.service.served {
			// Replies from a listener must not seed outbound agent history.
			direction = "INBOUND"
		}
		if _, err := stmt.Exec(k.id(), ev.TenantID, locationID, k.endpoint, hostname,
			procName, ev.ProcessPath, k.peer, k.service.port, ProtocolName(int(k.protocol)), direction, country,
			p.first, p.last, p.count, p.in, p.out, p.domain); err != nil {
			return fmt.Errorf("insert communication profile batch: %w", err)
		}
	}
	return nil
}

// InsertTelemetryBatch is the durable ingestion boundary for the hub. Event
// rows and their communication projection commit together, so a successful
// response cannot leave one accepted representation missing the other.
func (s *Store) InsertTelemetryBatch(events []Event, hostname, locationID string) error {
	return s.IngestTelemetryBatch(events, hostname, locationID)
}

func (s *Store) IngestTelemetryBatch(events []Event, hostname, locationID string) error {
	if len(events) == 0 {
		return nil
	}

	ephemeralFrom := s.GetDetectionTuning().EphemeralPortFrom
	s.mu.Lock()
	defer s.mu.Unlock()
	started := time.Now()
	defer recordIngest(started, len(events))

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin telemetry batch: %w", err)
	}
	defer tx.Rollback()

	if err := writeCommunicationProfiles(tx, events, hostname, locationID, ephemeralFrom); err != nil {
		return err
	}
	flows, err := s.flowWriter.begin(tx, true).write(events, ephemeralFrom)
	if err != nil {
		return fmt.Errorf("insert telemetry flows: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit telemetry batch: %w", err)
	}
	flows.commit()
	return nil
}
