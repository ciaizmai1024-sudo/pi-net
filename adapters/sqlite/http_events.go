package sqlite

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"pinet/internal/telemetry"
)

var httpRangePattern = regexp.MustCompile(`^bytes=[0-9]*-[0-9]*(,[0-9]*-[0-9]*)*$`)
var httpContentRangePattern = regexp.MustCompile(`^bytes (?:[0-9]+-[0-9]+|\*)/(?:[0-9]+|\*)$`)

func validateHTTPEvent(e telemetry.HTTPAuditEvent) error {
	invalid := errors.New("invalid HTTP event")
	if len(e.ID) != 32 || len(e.TargetHMAC) != 64 {
		return invalid
	}
	if _, err := hex.DecodeString(e.ID); err != nil {
		return invalid
	}
	if _, err := hex.DecodeString(e.TargetHMAC); err != nil {
		return invalid
	}
	if e.Timestamp.IsZero() || e.SourcePort == 0 || e.DestinationPort == 0 {
		return invalid
	}
	client, err := netip.ParseAddr(e.ClientIP)
	if err != nil {
		return invalid
	}
	dest, err := netip.ParseAddr(e.DestinationIP)
	if err != nil || client.BitLen() != dest.BitLen() {
		return invalid
	}
	if e.ClientMAC != "" {
		m, err := net.ParseMAC(e.ClientMAC)
		if err != nil || len(m) != 6 {
			return invalid
		}
	}
	if len(e.Interface) == 0 || len(e.Interface) > 15 || strings.ContainsAny(e.Interface, " /\\\t\r\n") {
		return invalid
	}
	if len(e.Host) == 0 || len(e.Host) > 253 {
		return invalid
	}
	for _, r := range e.Host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-:[]", r)) {
			return invalid
		}
	}
	switch e.Method {
	case "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE":
	default:
		return invalid
	}
	switch e.PathClass {
	case "unknown", "audio_extension", "image_extension", "video_extension":
	default:
		return invalid
	}
	switch e.Completion {
	case "complete", "incomplete", "unknown":
	default:
		return invalid
	}
	if len(e.Range) > 512 || e.Range != "" && !httpRangePattern.MatchString(e.Range) {
		return invalid
	}
	if len(e.ContentRange) > 128 || e.ContentRange != "" && !httpContentRangePattern.MatchString(e.ContentRange) {
		return invalid
	}
	if len(e.ContentType) > 127 || len(e.CacheControl) > 255 || len(e.LastModified) > 63 || len(e.Age) > 15 || len(e.CaptureSource) > 64 {
		return invalid
	}
	if e.ETagHMAC != "" && (len(e.ETagHMAC) != 64 || len(e.TargetHMAC) != 64) {
		return invalid
	}
	if e.ETagHMAC != "" {
		if _, err := hex.DecodeString(e.ETagHMAC); err != nil {
			return invalid
		}
	}
	if e.FlowID != "" && (len(e.FlowID) != 32 || len(e.ID) != 32) {
		if _, err := hex.DecodeString(e.FlowID); err != nil {
			return invalid
		}
	}
	switch e.RequestResponseStatus {
	case "", "paired", "request_only", "incomplete":
	default:
		return invalid
	}
	if e.Status != nil && (*e.Status < 100 || *e.Status > 599) {
		return invalid
	}
	if e.DeclaredContentLength != nil && *e.DeclaredContentLength < 0 {
		return invalid
	}
	return nil
}

// InsertHTTPBatch is transactional and persists a fixed, validated metadata
// schema, not arbitrary JSON or packet/body data.
func (s *Store) InsertHTTPBatch(ctx context.Context, events []telemetry.HTTPAuditEvent, retainSince time.Time) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO http_events(id,observed_at,client_ip,host,method,status,path_class,has_range,payload) VALUES(?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range events {
		if err = validateHTTPEvent(e); err != nil {
			return err
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if _, err = stmt.ExecContext(ctx, e.ID, e.Timestamp.UnixNano(), e.ClientIP, e.Host, e.Method, e.Status, e.PathClass, e.Range != "", string(raw)); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM http_events WHERE observed_at < ?`, retainSince.UnixNano()); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) PruneHTTP(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM http_events WHERE observed_at < ?`, before.UnixNano())
	return err
}

type HTTPQuery struct {
	Since, Until                      time.Time
	ClientIP, Host, Method, PathClass string
	Status                            int
	RangeOnly                         bool
	Limit, Offset                     int
}

func (s *Store) HTTPFlowsPage(ctx context.Context, q HTTPQuery) ([]telemetry.HTTPAuditEvent, int, error) {
	if q.Limit < 1 || q.Limit > 500 || q.Offset < 0 {
		return nil, 0, errors.New("invalid pagination")
	}
	where := " WHERE 1=1"
	args := []any{}
	for _, v := range []struct{ col, val string }{{"client_ip", q.ClientIP}, {"host", q.Host}, {"method", q.Method}, {"path_class", q.PathClass}} {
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
	if q.Status != 0 {
		where += " AND status = ?"
		args = append(args, q.Status)
	}
	if q.RangeOnly {
		where += " AND has_range = 1"
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM http_events`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, q.Limit, q.Offset)
	rows, err := s.db.QueryContext(ctx, `SELECT payload FROM http_events`+where+` ORDER BY observed_at DESC,id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []telemetry.HTTPAuditEvent{}
	for rows.Next() {
		var raw string
		var e telemetry.HTTPAuditEvent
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

// HTTPStatusCounts reports persisted transaction states. It counts stored
// events, not network transactions, and is unavailable when the query fails.
type HTTPStatusCounts struct {
	Total, Paired, RequestOnly, Incomplete int
}

func (s *Store) HTTPStatusCounts(ctx context.Context, since, until time.Time) (HTTPStatusCounts, error) {
	var out HTTPStatusCounts
	rows, err := s.db.QueryContext(ctx, `SELECT json_extract(payload, '$.request_response_status'), COUNT(*) FROM http_events WHERE observed_at >= ? AND observed_at <= ? GROUP BY 1`, since.UnixNano(), until.UnixNano())
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var status sql.NullString
		var n int
		if err = rows.Scan(&status, &n); err != nil {
			return out, err
		}
		out.Total += n
		switch status.String {
		case "paired":
			out.Paired += n
		case "request_only":
			out.RequestOnly += n
		case "incomplete":
			out.Incomplete += n
		}
	}
	return out, rows.Err()
}
