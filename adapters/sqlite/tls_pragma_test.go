package sqlite

import (
	"context"
	"path/filepath"
	"testing"
)

func TestReportSQLiteDefaults(t *testing.T) {
	s, e := Open(context.Background(), filepath.Join(t.TempDir(), "defaults.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for _, q := range []string{"journal_mode", "synchronous", "wal_autocheckpoint", "busy_timeout"} {
		var v string
		if e = s.db.QueryRow("PRAGMA " + q).Scan(&v); e != nil {
			t.Fatal(e)
		}
		t.Logf("%s=%s", q, v)
	}
}
