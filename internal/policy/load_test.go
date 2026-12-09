package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadPolicyRequiresPrivateStrictJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	write := func(data string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"ap_mode":"allowlist","rules":[{"mac":"02:11:22:33:44:55","access":"allow","block_internet":true}]}`, 0600)
	e, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if e.Evaluate("02:11:22:33:44:55").InternetAllowed {
		t.Fatal("internet block not reflected")
	}
	write(`{"ap_mode":"open","extra":true}`, 0600)
	if _, err := Load(path); err == nil {
		t.Fatal("unknown field accepted")
	}
	write(`{} {}`, 0600)
	if _, err := Load(path); err == nil {
		t.Fatal("trailing object accepted")
	}
	write(`null`, 0600)
	if _, err := Load(path); err == nil {
		t.Fatal("null policy accepted")
	}
	write(`{}`, 0644)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("err=%v", err)
	}
}

func TestLoadPolicyEnforcesFileSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.json")
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", MaxPolicyFileBytes+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("oversized policy accepted")
	}
}
