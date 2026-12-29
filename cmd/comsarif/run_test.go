package main

import (
	"bytes"
	"encoding/json/jsontext"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr string
	}{
		{"missing audit", nil, 2, "missing required --audit flag"},
		{"missing lock", []string{"--audit", "audit.json"}, 2, "missing required --lock flag"},
		{"extra argument", []string{"--audit", "audit.json", "--lock", "composer.lock", "extra"}, 2, "unexpected arguments: extra"},
		{"unknown flag", []string{"--unknown"}, 2, "flag provided but not defined"},
		{"missing flag value", []string{"--audit"}, 2, "flag needs an argument"},
		{"invalid boolean flag", []string{"--version=invalid"}, 2, "invalid boolean value"},
		{"help", []string{"--help"}, 0, "USAGE:"},
		{"version", []string{"--version"}, 0, "ComSARIF"},
		{"short version", []string{"-v"}, 0, "ComSARIF"},
		{"operational failure", []string{"--audit", "missing.json", "--lock", "composer.lock"}, 1, "open audit path"},
		{"version with positional argument", []string{"--version", "unexpected"}, 0, "ComSARIF"},
		{"version with invalid flag", []string{"--version", "--unknown"}, 2, "flag provided but not defined"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := run(append([]string{"comsarif"}, tt.args...), &stdout, &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if stdout.Len() != 0 {
				t.Errorf("unexpected stdout: %q", stdout.String())
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestRun_Repeated(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// Explicit root and paths keep both invocations independent of cwd.
	audit, lock := filepath.Join(dir, "audit.json"), filepath.Join(dir, "composer.lock")
	if err := os.WriteFile(audit, []byte(`{"advisories":[],"abandoned":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, []byte(`{"packages":[],"packages-dev":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		var stdout, stderr bytes.Buffer
		if code := run(
			[]string{"comsarif", "--audit", audit, "--lock", lock, "--root", dir},
			&stdout,
			&stderr,
		); code != 0 {
			t.Fatalf("exit code = %d: %s", code, stderr.String())
		}
		if stderr.Len() != 0 || !jsontext.Value(stdout.Bytes()).IsValid() {
			t.Fatalf("invalid output: stdout %q, stderr %q", stdout.String(), stderr.String())
		}
	}
}
