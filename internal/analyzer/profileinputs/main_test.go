package main

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

func TestProfileInputScope(t *testing.T) {
	parent := t.TempDir()
	projects := []string{filepath.Join(parent, "left"), filepath.Join(parent, "right")}
	for _, root := range projects {
		if err := os.MkdirAll(filepath.Join(root, "ERB", "ignored"), 0o700); err != nil {
			t.Fatal(err)
		}
		for name, contents := range map[string]string{
			".eracheckrc":          "\ufeffengine=emuera-em\nexclude=ERB/ignored/**\n",
			"emuera.config":        "Search subfolders:NO\nUse ERD:NO\n",
			"ERB/main.erb":         "@MAIN\nRETURN\n",
			"ERB/ignored/skip.erb": "@SKIP\nRETURN\n",
		} {
			if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	ignored := filepath.Join(projects[1], "ERB", "ignored", "skip.erb")
	if err := os.WriteFile(ignored, []byte("@CHANGED\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var left, right bytes.Buffer
	if err := run([]string{"hash", projects[0]}, &left); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"hash", projects[1]}, &right); err != nil {
		t.Fatal(err)
	}
	if left.String() != right.String() {
		t.Fatalf("excluded source changed fingerprint: %q %q", left.String(), right.String())
	}
	if err := os.WriteFile(filepath.Join(projects[1], "ERB", "main.erb"), []byte("@MAIN\nPRINTL changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	right.Reset()
	if err := run([]string{"hash", projects[1]}, &right); err != nil {
		t.Fatal(err)
	}
	if left.String() == right.String() {
		t.Fatal("changed selected source kept the fingerprint")
	}
}

func TestProfileGuardFollowsSelectedDirectories(t *testing.T) {
	root, target := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "ERB"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "ERB", "linked")); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, ".eracheckrc")
	runtime := filepath.Join(root, "emuera.config")
	if err := os.WriteFile(config, []byte("engine=emuera-em\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runtime, []byte("Search subfolders:NO\nUse ERD:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(target, "out")
	if err := run([]string{"guard", root, destination}, &bytes.Buffer{}); err != nil {
		t.Fatalf("inactive source directory: %v", err)
	}
	if err := os.WriteFile(runtime, []byte("Search subfolders:YES\nUse ERD:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"guard", root, destination}, &bytes.Buffer{}); err == nil {
		t.Fatal("accepted output in an active source directory")
	}
	if err := os.WriteFile(config, []byte("\ufeffexclude=ERB/linked/**\nengine=emuera-em\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"guard", root, destination}, &bytes.Buffer{}); err != nil {
		t.Fatalf("excluded source directory: %v", err)
	}
}

func TestProfileHashDistinguishesSourceLinks(t *testing.T) {
	parent := t.TempDir()
	var hashes [2]string
	for i, name := range []string{"copies", "links"} {
		root := filepath.Join(parent, name)
		if err := os.MkdirAll(filepath.Join(root, "ERB"), 0o700); err != nil {
			t.Fatal(err)
		}
		original := filepath.Join(root, "ERB", "main.erb")
		if err := os.WriteFile(original, []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		other := filepath.Join(root, "ERB", "other.erb")
		var err error
		if i == 0 {
			err = os.WriteFile(other, []byte("@MAIN\nRETURN\n"), 0o600)
		} else {
			err = os.Symlink("main.erb", other)
		}
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := run([]string{"hash", root}, &out); err != nil {
			t.Fatal(err)
		}
		hashes[i] = out.String()
	}
	if hashes[0] == hashes[1] {
		t.Fatal("source link and separate copy produced the same fingerprint")
	}
}

func TestProfileHashSourceCollisionObservations(t *testing.T) {
	for _, single := range []bool{true, false} {
		name := "directory"
		if single {
			name = "single file"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			config := "engine=emuera-em\n"
			if !single {
				config += "exclude=MAIN.ERB\n"
			}
			if err := os.WriteFile(filepath.Join(root, ".eracheckrc"), []byte(config), 0o600); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(root, "main.erb")
			if err := os.WriteFile(file, []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			target := root
			if single {
				target = file
			}
			hash := func() string {
				t.Helper()
				var out bytes.Buffer
				if err := run([]string{"hash", target}, &out); err != nil {
					t.Fatal(err)
				}
				return out.String()
			}
			before := hash()
			other := filepath.Join(root, "MAIN.ERB")
			if err := os.WriteFile(other, []byte("@OTHER\nRETURN\n"), 0o000); err != nil {
				t.Fatal(err)
			}
			after := hash()
			if before == after {
				t.Fatal("source collision did not change the fingerprint")
			}
			if err := os.Remove(other); err != nil {
				t.Fatal(err)
			}
			if before != hash() {
				t.Fatal("removing source collision did not restore the fingerprint")
			}
		})
	}
}

func TestProfileHashExcludedUserTableObservations(t *testing.T) {
	for _, test := range []struct {
		name, excluded string
		files          map[string]string
	}{
		{
			name: "primary", excluded: "ERB/USER_A.erd",
			files: map[string]string{"ERB/included/USER_A.erd": "5,OUTSIDE\n"},
		},
		{
			name: "companion", excluded: "ERB/USER_A.als",
			files: map[string]string{"ERB/USER_A.erd": "0,ONE\n", "CSV/USER_A.csv": "1,TWO\n", "CSV/USER_A.als": "bad,NAME\n"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				".eracheckrc":     "engine=emuera-em\nexclude=" + test.excluded + "\n",
				"emuera.config":   "Search subfolders:YES\nUse ERD:YES\n",
				"ERB/globals.erh": "#DIM USER_A,2\n",
				"ERB/main.erb":    "@MAIN\nRETURN\n",
			}
			maps.Copy(files, test.files)
			for path, source := range files {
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
			excluded := filepath.Join(root, test.excluded)
			if err := os.WriteFile(excluded, []byte("0,NAME\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			after := hash()
			if before == after {
				t.Fatal("excluded table uncertainty did not change the fingerprint")
			}
			if err := os.WriteFile(excluded, []byte("1,OTHER\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if hash() != after {
				t.Fatal("excluded table contents changed the fingerprint")
			}
			if err := os.Remove(excluded); err != nil {
				t.Fatal(err)
			}
			if hash() != before {
				t.Fatal("removing excluded table did not restore the fingerprint")
			}
		})
	}
}

func TestProfileHashExcludedLazyProviderCollision(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		".eracheckrc":     "engine=emuera-em\nexclude=ERB/hidden\n",
		"emuera.config":   "Use ERD:NO\nSearch subfolders:YES\n",
		"lazyloading.cfg": ".\n", "lazyloading.dat": "USER_FOO\thidden/foo.erb\n",
		"ERB/main.erb":       "@MAIN\nCALL USER_FOO\nRETURN\n",
		"ERB/hidden/foo.erb": "@USER_FOO\nRETURN\n",
	}
	for path, source := range files {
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
	excluded := filepath.Join(root, "ERB/hidden/FOO.ERB")
	if err := os.WriteFile(excluded, []byte("@USER_FOO\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	after := hash()
	if before == after {
		t.Fatal("excluded lazy provider collision did not change the fingerprint")
	}
	if err := os.WriteFile(excluded, []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if hash() != after {
		t.Fatal("excluded provider contents changed the fingerprint")
	}
	if err := os.Remove(excluded); err != nil {
		t.Fatal(err)
	}
	if hash() != before {
		t.Fatal("removing the collision did not restore the fingerprint")
	}
}
