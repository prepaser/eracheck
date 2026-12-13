package frontend

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSourcePreloadCollisionNamesAndExclusions(t *testing.T) {
	selected := []string{"root/A.ERB", "root/a.ERB", "root/Σ.erb", "root/σ.erb", "root/XS.erb", "root/Xſ.erb", "root/other.erb"}
	for _, engine := range []string{"emuera-em", "common", "emuera-1824"} {
		got, opaque := sourcePreloadCollisions(selected, nil, "root", engine)
		if len(opaque) != 0 {
			t.Fatalf("engine=%s observed sources were marked opaque: %#v", engine, opaque)
		}
		for _, path := range selected {
			want := engine != "emuera-1824" && (path == "root/A.ERB" || path == "root/a.ERB" || path == "root/Σ.erb" || path == "root/σ.erb")
			if got[path] != want {
				t.Fatalf("engine=%s path=%q collision=%v want=%v", engine, path, got[path], want)
			}
		}
	}
	excluded := []sourceDiscoveryExcluded{{path: "root/upper.erb", file: true}, {path: "root/HIDDEN", directory: true}, {path: "root/FOLDER", file: true}}
	paths := []string{"root/UPPER.ERB", "root/hidden/sub.erb", "root/folder/sub.erb", "root/unrelated.erb"}
	got, opaque := sourcePreloadCollisions(paths, excluded, "root", "emuera-em")
	for _, path := range paths {
		want := path == "root/UPPER.ERB" || path == "root/hidden/sub.erb"
		if got[path] != want {
			t.Fatalf("excluded path=%q collision=%v want=%v", path, got[path], want)
		}
		if opaque[path] != want {
			t.Fatalf("excluded path=%q opaque=%v want=%v", path, opaque[path], want)
		}
	}
}

func TestSourcePreloadCollisionPreservesInvalidPathBytes(t *testing.T) {
	paths := []string{"root/\xfe.erb", "root/\xff.erb", "root/\ufffd.erb", "root/A\xfe.erb", "root/a\xfe.erb"}
	collisions, opaque := sourcePreloadCollisions(paths, nil, "root", "emuera-em")
	if len(opaque) != 0 {
		t.Fatalf("observed sources were marked opaque: %#v", opaque)
	}
	for _, path := range paths {
		want := path == "root/A\xfe.erb" || path == "root/a\xfe.erb"
		if collisions[path] != want {
			t.Fatalf("path=%q collision=%v want=%v", path, collisions[path], want)
		}
	}
}

func TestSourcePreloadSingleFileChecksSiblings(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "main.erb")
	other := filepath.Join(root, "MAIN.ERB")
	if err := os.WriteFile(first, []byte("@ONE\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clean, err := Load(Request{Root: first, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if clean.Project.SourceSetAmbiguous() || clean.Project.Sources()[0].LoaderEffectsOpaque {
		t.Fatal("single file without a colliding sibling was marked ambiguous")
	}
	if err := os.WriteFile(other, []byte("@TWO\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	firstInfo, err := os.Stat(first)
	if err != nil {
		t.Fatal(err)
	}
	otherInfo, err := os.Stat(other)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(firstInfo, otherInfo) {
		t.Skip("filesystem does not support case-distinct filenames")
	}
	result, err := Load(Request{Root: first, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Project.SourceSetAmbiguous() || len(result.Project.Sources()) != 1 || !result.Project.Sources()[0].SourceSetAmbiguous || !result.Project.Sources()[0].LoaderEffectsOpaque {
		t.Fatalf("single-file cache ambiguity was not retained: %#v", result.Project.Sources())
	}
	legacy, err := Load(Request{Root: first, Engine: "emuera-1824"})
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Project.SourceSetAmbiguous() || legacy.Project.Sources()[0].SourceSetAmbiguous {
		t.Fatal("legacy source was incorrectly marked as using the modern preload cache")
	}
}

func TestLoadDeduplicatesDirectCharacterReadError(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(root, "CSV", "CharaBad.csv")
	if err := os.Symlink("missing", broken); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, issue := range result.Candidates {
		if issue.Code == "ERA000" && issue.At.File == broken {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("ERA000 for %q: count=%d candidates=%#v", broken, count, result.Candidates)
	}
}

func TestExcludedCollidingSymlinkIsNotRead(t *testing.T) {
	root := t.TempDir()
	selected := filepath.Join(root, "A.ERB")
	if err := os.WriteFile(selected, []byte("@ONE\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	excluded := filepath.Join(root, "a.ERB")
	if err := os.Symlink("missing", excluded); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.ERB"), []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em", Excludes: []string{"a.ERB"}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, source := range result.Project.Sources() {
		if source.Path == selected {
			found = source.SourceSetAmbiguous && source.LoaderEffectsOpaque
		}
	}
	if !found || !result.Project.SourceSetAmbiguous() {
		t.Fatal("excluded collision did not mark the selected source opaque")
	}
	for _, issue := range result.Candidates {
		if issue.Code == "ERA000" && issue.At.File == excluded {
			t.Fatalf("excluded symlink was read: %#v", result.Candidates)
		}
	}
}

func TestUnreadableSelectedCollisionMakesAlternativeOpaque(t *testing.T) {
	root := t.TempDir()
	selected := filepath.Join(root, "A.ERB")
	unread := filepath.Join(root, "a.ERB")
	if err := os.WriteFile(selected, []byte("@ONE\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unread, []byte("@TWO\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(selected)
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.Stat(unread)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(first, second) {
		t.Skip("filesystem does not support case-distinct filenames")
	}
	if err := os.Chmod(unread, 0); err != nil {
		t.Skipf("cannot restrict file: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(unread, 0o600) })
	if _, err := os.ReadFile(unread); err == nil {
		t.Skip("file permissions do not restrict this user")
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Project.SourcesComplete() || !result.Project.SourceSetAmbiguous() {
		t.Fatal("unreadable alternative did not make sources incomplete")
	}
	found := false
	for _, source := range result.Project.Sources() {
		if source.Path == selected {
			found = source.LoaderEffectsOpaque
		}
	}
	if !found {
		t.Fatal("unreadable cache alternative did not mark loader effects opaque")
	}
	for _, issue := range result.Candidates {
		if issue.Code == "ERA000" && issue.At.File == unread {
			return
		}
	}
	t.Fatalf("missing read failure for %q: %#v", unread, result.Candidates)
}
