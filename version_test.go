package main

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestVersionFile(t *testing.T) {
	data, err := os.ReadFile("VERSION")
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != versionText || string(data) != version()+"\n" {
		t.Fatal("VERSION must match the embedded version and end with one newline")
	}
	if !regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`).MatchString(version()) {
		t.Fatalf("invalid release version: %q", version())
	}
}

func TestRunVersion(t *testing.T) {
	for _, flag := range []string{"-version", "--version"} {
		var out, err bytes.Buffer
		if code := run([]string{flag}, &out, &err); code != 0 || out.String() != "eracheck "+version()+"\n" || err.Len() != 0 {
			t.Fatalf("code/output mismatch: %d %q %q", code, out.String(), err.String())
		}
	}
	for _, args := range [][]string{
		{"-version", "missing-project"},
		{"-version", "-list-rules"},
		{"-version", "-explain", "ERA200"},
		{"-version", "-format", "json"},
	} {
		var out, err bytes.Buffer
		if code := run(args, &out, &err); code != 2 || out.Len() != 0 {
			t.Fatalf("invalid invocation accepted: %v, code=%d, stdout=%q", args, code, out.String())
		}
	}
	var err bytes.Buffer
	if code := run([]string{"-version"}, errorWriter{}, &err); code != 2 || !strings.Contains(err.String(), writeOutputError) {
		t.Fatalf("write failure not reported: %d %q", code, err.String())
	}
}
