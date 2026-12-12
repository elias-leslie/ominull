package storage

import (
	"context"
	"database/sql"
	"time"

	"ominull/hub/pkg/netaddr"
)

const recentPeerSQL = `SELECT timestamp, last_at, dst_ip FROM flows
	WHERE endpoint_ref = (SELECT id FROM flow_endpoints WHERE endpoint_id = ? AND tenant_id = ?)
	  AND timestamp >= ? AND timestamp <= ?
	  AND dst_ip NOT IN ('', '0.0.0.0', '::')
	ORDER BY timestamp DESC`

// RecentPeerObservation returns one usable connection time in the current
// enrollment, or zero if none qualifies. A minute row keeps the timestamp of
// its first sample, so seek from the start of the first eligible minute and
// check the precise last observation before accepting a row.
func (s *Store) RecentPeerObservation(ctx context.Context, tenantID, endpointID string, enrolledAt, now time.Time, window time.Duration) (time.Time, error) {
	cutoff := now.Add(-window)
	start := cutoff
	if enrolledAt.After(start) {
		start = enrolledAt
	}
	rows, err := s.db.QueryContext(ctx, recentPeerSQL, endpointID, tenantID, flowTime(start.Truncate(time.Minute)), now.UTC())
	if err != nil {
		return time.Time{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var at time.Time
		var last sql.NullInt64
		var dst string
		if err := rows.Scan(&at, &last, &dst); err != nil {
			return time.Time{}, err
		}
		since := enrolledAt
		if last.Valid {
			at = time.Unix(0, last.Int64).UTC()
		} else {
			// Without an observation interval, flows retain whole seconds only.
			since = since.Truncate(time.Second)
		}
		if at.Before(since) || !at.After(cutoff) || at.After(now) {
			continue
		}
		if peer, err := netaddr.Parse(dst); err == nil && !peer.IsUnspecified() {
			return at.UTC(), nil
		}
	}
	return time.Time{}, rows.Err()
}
