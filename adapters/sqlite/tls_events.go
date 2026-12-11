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

// PruneTLS removes expired metadata even when there is no new capture traffic.
func (s *Store) PruneTLS(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM tls_events WHERE observed_at < ?`, before.UnixNano())
	return err
}

type TLSQuery struct {
	Since, Until                            time.Time
	ClientIP, ClientMAC, DestinationIP, SNI string
	ALPN, ParseStatus                       string
	DestinationPort                         int
	ECH                                     *bool
	Limit, Offset                           int
}

func (s *Store) TLSFlows(ctx context.Context, q TLSQuery) ([]telemetry.TLSFlowEvent, error) {
	rows, _, err := s.TLSFlowsPage(ctx, q)
	return rows, err
}
func (s *Store) TLSFlowsPage(ctx context.Context, q TLSQuery) ([]telemetry.TLSFlowEvent, int, error) {
	if q.Limit < 1 || q.Limit > 500 || q.Offset < 0 {
		return nil, 0, fmt.Errorf("invalid pagination")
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
	if q.DestinationPort != 0 {
		where += " AND json_extract(payload, '$.destination_port') = ?"
		args = append(args, q.DestinationPort)
	}
	if q.ParseStatus != "" {
		where += " AND json_extract(payload, '$.parse_status') = ?"
		args = append(args, q.ParseStatus)
	}
	if q.ALPN != "" {
		where += " AND EXISTS (SELECT 1 FROM json_each(tls_events.payload, '$.alpn_offered') WHERE value = ?)"
		args = append(args, q.ALPN)
	}
	if q.ECH != nil {
		where += " AND json_extract(payload, '$.ech_present') = ?"
		args = append(args, *q.ECH)
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tls_events`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, q.Limit, q.Offset)
	rows, err := s.db.QueryContext(ctx, `SELECT payload FROM tls_events`+where+` ORDER BY observed_at DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []telemetry.TLSFlowEvent{}
	for rows.Next() {
		var raw string
		var e telemetry.TLSFlowEvent
		if err = rows.Scan(&raw); err != nil {
			return nil, 0, err
		}
		if err = json.Unmarshal([]byte(raw), &e); err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}
