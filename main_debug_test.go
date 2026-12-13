package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestExplicitDebugFalseOverridesConfig(t *testing.T) {
	root := t.TempDir()
	for name, data := range map[string]string{".eracheckrc": "debug=true\n", "main.erb": "@MAIN\nASSERT 1/0\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, flag := range []string{"", "-debug=false", "-debug=true"} {
		args := []string{"-format", "json", "-fail-level", "none"}
		if flag != "" {
			args = append(args, flag)
		}
		args = append(args, root)
		var out, errout bytes.Buffer
		if code := run(args, &out, &errout); code != 0 {
			t.Fatalf("%s: %d %s", flag, code, errout.String())
		}
		var result struct{ Diagnostics []struct{ Code string } }
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, d := range result.Diagnostics {
			found = found || d.Code == "ERA146"
		}
		if found != (flag != "-debug=false") {
			t.Fatalf("%s: division diagnostic=%v: %s", flag, found, out.String())
		}
	}
}
