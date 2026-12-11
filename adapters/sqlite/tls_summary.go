package sqlite

import (
	"context"
	"fmt"
	"time"
)

// TLSSummary counts persisted terminal events, not all TCP connections or all
// TLS handshakes. Missing, dropped, timed-out and unobserved traffic is excluded.
type TLSSummary struct {
	Events     int64 `json:"events"`
	Parsed     int64 `json:"parsed"`
	VisibleSNI int64 `json:"visible_sni"`
	ECHOffered int64 `json:"ech_offered"`
}

func (s *Store) TLSSummary(ctx context.Context, start, end time.Time) (TLSSummary, error) {
	var v TLSSummary
	if start.IsZero() || end.IsZero() || !start.Before(end) || end.Sub(start) > 48*time.Hour {
		return v, fmt.Errorf("invalid summary range")
	}
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN json_extract(payload,'$.parse_status') IN ('sni_visible','sni_missing','ech_offered_outer_sni_only') THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN sni != '' AND json_extract(payload,'$.parse_status') IN ('sni_visible','sni_missing','ech_offered_outer_sni_only') THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN json_extract(payload,'$.parse_status') IN ('sni_visible','sni_missing','ech_offered_outer_sni_only') AND json_extract(payload,'$.ech_present') = 1 THEN 1 ELSE 0 END),0) FROM tls_events WHERE observed_at >= ? AND observed_at < ?`, start.UnixNano(), end.UnixNano()).Scan(&v.Events, &v.Parsed, &v.VisibleSNI, &v.ECHOffered)
	return v, err
}
