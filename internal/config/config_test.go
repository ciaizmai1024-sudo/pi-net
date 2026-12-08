package config

import (
	"io"
	"testing"
)

func TestParse(t *testing.T) {
	c, err := Parse([]string{"-port", "1234", "-db", "test.db"}, io.Discard)
	if err != nil || c.Address() != "127.0.0.1:1234" || c.DatabasePath != "test.db" {
		t.Fatalf("config=%+v err=%v", c, err)
	}
	c, err = Parse(nil, io.Discard)
	if err != nil || c.Port != 8080 {
		t.Fatalf("config=%+v err=%v", c, err)
	}
}
func TestParseRejectsInvalid(t *testing.T) {
	for _, args := range [][]string{{"-port", "0"}, {"-port", "65536"}, {"-port", "-1"}, {"-listen", "0.0.0.0"}, {"extra"}} {
		if _, err := Parse(args, io.Discard); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
