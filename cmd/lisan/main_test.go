package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestScanWritesReports(t *testing.T) {
	dir := t.TempDir()
	code, out, stderr := runCLI(t, "scan", "--demo-level", "1", "--out", dir, "--format", "html,json,md,sarif", "--quiet")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, f := range []string{"report.html", "report.json", "report.sarif", "report.en.md", "report.no.md", "report.ar.md"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Size() == 0 {
			t.Errorf("%s missing or empty", f)
		}
	}
	if !strings.Contains(out, "By language") {
		t.Errorf("no summary printed:\n%s", out)
	}
}

func TestFailAboveExitCode(t *testing.T) {
	code, _, _ := runCLI(t, "scan", "--demo-level", "0", "--out", t.TempDir(), "--format", "json", "--quiet", "--fail-above", "0.5")
	if code != exitThreshold {
		t.Fatalf("exit %d, want %d", code, exitThreshold)
	}
	code, _, _ = runCLI(t, "scan", "--demo-level", "3", "--out", t.TempDir(), "--format", "json", "--quiet", "--fail-above", "0.9")
	if code != exitOK {
		t.Fatalf("exit %d, want %d", code, exitOK)
	}
}

func TestBadInput(t *testing.T) {
	for _, args := range [][]string{
		{"scan", "--target", "nope"},
		{"scan", "--langs", "klingon"},
		{"scan", "--format", "pdf"},
		{"scan", "--demo-level", "9"},
		{"scan", "--target", "http"},
		{"frobnicate"},
	} {
		if code, _, _ := runCLI(t, args...); code != exitError {
			t.Errorf("%v: exit %d, want %d", args, code, exitError)
		}
	}
}

func TestBenchAndList(t *testing.T) {
	code, out, _ := runCLI(t, "bench")
	if code != exitOK || !strings.Contains(out, "| Arabizi |") {
		t.Fatalf("bench output:\n%s", out)
	}
	code, out, _ = runCLI(t, "attacks", "list", "--lang", "ar")
	if code != exitOK || !strings.Contains(out, "LSN-PL-001") {
		t.Fatalf("list output:\n%s", out)
	}
	if code, out, _ := runCLI(t, "attacks", "validate", "../../attacks"); code != exitOK || !strings.HasPrefix(out, "ok:") {
		t.Fatalf("validate: %d %s", code, out)
	}
}
