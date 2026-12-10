package sqlite

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"pinet/internal/telemetry"
)

// InsertTLSBatch persists parsed metadata only; raw packet data must never be
// added to TLSFlowEvent. The transaction is all-or-nothing.
func (s *Store) InsertTLSBatch(ctx context.Context, events []telemetry.TLSFlowEvent, retainSince time.Time) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO tls_events(id,observed_at,client_ip,client_mac,destination_ip,sni,payload) VALUES(?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range events {
		if e.ID == "" || e.Timestamp.IsZero() {
			return fmt.Errorf("invalid TLS event")
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if _, err = stmt.ExecContext(ctx, e.ID, e.Timestamp.UnixNano(), e.ClientIP, e.ClientMAC, e.DestinationIP, e.SNI, string(raw)); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM tls_events WHERE observed_at < ?`, retainSince.UnixNano()); err != nil {
		return err
	}
	return tx.Commit()
}

type TLSQuery struct {
	Since, Until                            time.Time
	ClientIP, ClientMAC, DestinationIP, SNI string
	Limit, Offset                           int
}

func (s *Store) TLSFlows(ctx context.Context, q TLSQuery) ([]telemetry.TLSFlowEvent, error) {
	if q.Limit < 1 || q.Limit > 500 || q.Offset < 0 {
		return nil, fmt.Errorf("invalid pagination")
	}
	where := " WHERE 1=1"
	args := []any{}
	for _, v := range []struct{ col, val string }{{"client_ip", q.ClientIP}, {"client_mac", q.ClientMAC}, {"destination_ip", q.DestinationIP}, {"sni", q.SNI}} {
		if v.val != "" {
			where += " AND " + v.col + " = ?"
			args = append(args, v.val)
		}
	}
	if !q.Since.IsZero() {
		where += " AND observed_at >= ?"
		args = append(args, q.Since.UnixNano())
	}
	if !q.Until.IsZero() {
		where += " AND observed_at <= ?"
		args = append(args, q.Until.UnixNano())
	}
	args = append(args, q.Limit, q.Offset)
	rows, err := s.db.QueryContext(ctx, `SELECT payload FROM tls_events`+where+` ORDER BY observed_at DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []telemetry.TLSFlowEvent{}
	for rows.Next() {
		var raw string
		var e telemetry.TLSFlowEvent
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(raw), &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
