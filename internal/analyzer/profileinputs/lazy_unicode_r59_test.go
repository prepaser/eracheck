package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestProfileHashExcludedOrdinalDistinctProvider(t *testing.T) {
	root := t.TempDir()
	for path, source := range map[string]string{
		".eracheckrc":     "engine=emuera-em\nexclude=ERB/hidden\n",
		"emuera.config":   "Search subfolders:YES\n",
		"lazyloading.cfg": ".\n", "lazyloading.dat": "F\thidden/K.erb\n",
		"ERB/main.erb": "@MAIN\nRETURN\n", "ERB/hidden/K.erb": "@F\nRETURN\n",
	} {
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hash := func() string {
		t.Helper()
		var out bytes.Buffer
		if err := run([]string{"hash", root}, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	before := hash()
	if err := os.WriteFile(filepath.Join(root, "ERB/hidden/K.erb"), []byte("@OTHER\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if after := hash(); after != before {
		t.Fatalf("ordinal-distinct excluded provider changed fingerprint: %q != %q", after, before)
	}
}
