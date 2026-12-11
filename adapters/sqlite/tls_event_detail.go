package sqlite

import (
	"context"
	"encoding/json"
	"pinet/internal/telemetry"
)

func (s *Store) TLSFlowByID(ctx context.Context, id string) (telemetry.TLSFlowEvent, error) {
	var e telemetry.TLSFlowEvent
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT payload FROM tls_events WHERE id = ?`, id).Scan(&raw)
	if err != nil {
		return e, err
	}
	err = json.Unmarshal([]byte(raw), &e)
	return e, err
}
