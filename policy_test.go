package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProjectPolicyOverrides(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	if err := os.WriteFile(path, []byte("@MAIN\nPRINNTL hello\nCALL EXTERNAL\nRETURN\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(code int, want string, args ...string) {
		t.Helper()
		var out, err bytes.Buffer
		if got := run(args, &out, &err); got != code || !strings.Contains(out.String()+err.String(), want) {
			t.Fatalf("%v: code=%d stdout=%s stderr=%s", args, got, out.String(), err.String())
		}
	}
	check(1, "error[ERA103]", root)
	check(0, "warn[ERA104]", path)
	if err := os.WriteFile(filepath.Join(root, ".eracheckrc"), []byte("world=open\nbuiltin=EXTERNAL\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check(0, "warn[ERA104]", root)
	check(1, "1 errors, 0 warnings", "-world", "closed", path)
	check(0, "0 errors, 0 warnings", "-builtin", "PRINNTL", root)
	check(2, "unknown encoding", "-encoding", "invalid", root)
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Ignore case:NO\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("@MAIN\ncustom ok\nCUSTOM bad\nRETURN\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check(1, `unknown command "CUSTOM"`, "-engine", "emuera-em", "-world", "closed", "-builtin", "custom", root)
	check(1, "1 errors, 0 warnings", "-engine", "emuera-em", "-world", "closed", "-builtin", "custom", root)
}

func TestAmbiguousEncodingMetadata(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{"a.erb": "@MAIN\nPRINTL \xb0\xa1\nRETURN\n", "b.erb": "@OTHER\nRETURN\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, format := range []string{"json", "sarif", "text"} {
		var out, err bytes.Buffer
		if run([]string{"-format", format, root}, &out, &err) != 0 || strings.Contains(out.String(), "ERA003") {
			t.Fatalf("%s %s", out.String(), err.String())
		}
		if format == "text" {
			if !strings.Contains(out.String(), "ambiguous encodings (files)=1") {
				t.Fatal(out.String())
			}
		} else if !json.Valid(out.Bytes()) || !strings.Contains(out.String(), `"withheld":{"encoding":1}`) {
			t.Fatal(out.String())
		}
	}
}
