package frontend

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

const discoverSourcesFormat = "DiscoverSources() = %v, want %v"

func TestDiscoveryFollowsDirectorySymlinksAndMarksCyclesIncomplete(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestSource(t, filepath.Join(target, "nested.erb"))
	if err := os.Symlink(target, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(target, "cycle")); err != nil {
		t.Fatal(err)
	}
	result, err := discoverSourcesResult(root, nil, model.TriEnabled, model.TriDisabled, "emuera-em")
	if err != nil || !result.incomplete {
		t.Fatalf("discovery result=%#v err=%v", result, err)
	}
	want := filepath.Join(root, "link", "nested.erb")
	found := false
	for _, path := range result.files {
		if path == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("followed files=%v, want %s", result.files, want)
	}
}

func TestDiscoveryRecordsUnreadableEntryAsIssue(t *testing.T) {
	root := t.TempDir()
	writeTestSource(t, filepath.Join(root, "main.erb"))
	broken := filepath.Join(root, "broken.erb")
	if err := os.Symlink("missing.erb", broken); err != nil {
		t.Fatal(err)
	}
	result, err := discoverSourcesResult(root, nil, model.TriEnabled, model.TriDisabled, "emuera-em")
	if err != nil || !result.incomplete {
		t.Fatalf("discovery result=%#v err=%v", result, err)
	}
	if len(result.issues) != 1 || result.issues[0].path != broken || result.issues[0].err == nil {
		t.Fatalf("discovery issues=%#v, want broken entry error", result.issues)
	}
	if len(result.files) != 1 || result.files[0] != filepath.Join(root, "main.erb") {
		t.Fatalf("discovered files=%v", result.files)
	}
}

func TestDiscoveryRecordsBrokenERBRootSymlinkAsIssue(t *testing.T) {
	root := t.TempDir()
	writeTestSource(t, filepath.Join(root, "main.erb"))
	broken := filepath.Join(root, "ERB")
	if err := os.Symlink("missing-directory", broken); err != nil {
		t.Fatal(err)
	}
	result, err := discoverSourcesResult(root, nil, model.TriEnabled, model.TriDisabled, "emuera-em")
	if err != nil || !result.incomplete || len(result.issues) != 1 || result.issues[0].path != broken {
		t.Fatalf("discovery result=%#v err=%v", result, err)
	}
}

func TestDiscoveryExclusionsDoNotPoisonSymlinkCompleteness(t *testing.T) {
	root := t.TempDir()
	target := t.TempDir()
	writeTestSource(t, filepath.Join(target, "main.erb"))
	if err := os.Symlink("missing", filepath.Join(root, "ignored")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(target, "cycle")); err != nil {
		t.Fatal(err)
	}
	result, err := discoverSourcesResult(root, []string{"ignored", "link/cycle"}, model.TriEnabled, model.TriDisabled, "emuera-em")
	if err != nil || result.incomplete {
		t.Fatalf("excluded symlink result=%#v err=%v", result, err)
	}
	if len(result.files) != 1 || result.files[0] != filepath.Join(root, "link", "main.erb") {
		t.Fatalf("excluded symlink files=%v", result.files)
	}
}

func TestDiscoveryRecordsExcludedEntriesWithoutFollowingThem(t *testing.T) {
	root := t.TempDir()
	writeTestSource(t, filepath.Join(root, "main.erb"))
	file := filepath.Join(root, "skip.erb")
	writeTestSource(t, file)
	other := filepath.Join(root, "skip.txt")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "skip-dir")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "skip-link")
	if err := os.Symlink("missing", link); err != nil {
		t.Fatal(err)
	}
	result, err := discoverSourcesResult(root, []string{"skip.erb", "skip.txt", "skip-dir", "skip-link"}, model.TriEnabled, model.TriDisabled, "emuera-em")
	if err != nil || result.incomplete || len(result.issues) != 0 {
		t.Fatalf("discovery result=%#v err=%v", result, err)
	}
	got := map[string]sourceDiscoveryExcluded{}
	for _, entry := range result.excludedPaths {
		got[entry.path] = entry
	}
	want := map[string]sourceDiscoveryExcluded{
		file: {path: file, file: true},
		dir:  {path: dir, directory: true},
		link: {path: link, file: true, directory: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("excluded entries=%v, want %v", got, want)
	}
}

func TestExplicitSourceExclusions(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "main.erb")
	writeTestSource(t, file)
	if err := os.WriteFile(filepath.Join(root, ".eracheckignore"), []byte("*.erb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		excludes []string
		want     int
	}{{nil, 1}, {[]string{"*.erb"}, 0}, {[]string{"main.erb"}, 0}, {[]string{"other.erb"}, 1}} {
		files, err := DiscoverSources(file, test.excludes)
		if err != nil || len(files) != test.want {
			t.Fatalf("excludes %v: files=%v err=%v", test.excludes, files, err)
		}
	}
}

func TestGlobbedSubtreeExclusions(t *testing.T) {
	root := t.TempDir()
	for _, test := range []struct {
		pattern, path string
		want          bool
	}{
		{"patch*/**", "patchA", true},
		{"patch*/**", "patchA/deep/main.erb", true},
		{"patch*/**", "other/patchA/main.erb", false},
		{"assets/*/patch?/**", "assets/en/patch1", true},
		{"assets/*/patch?/**", "assets/en/patch1/deep/main.erb", true},
		{"assets/*/patch?/**", "assets/en/patch12/main.erb", false},
		{"patch/**", "patch/deep/main.erb", true},
		{"patch/**", "patchA/main.erb", false},
		{"patch[1]/**", "patch[1]/main.erb", true},
		{"patch[1]/**", "patch1/main.erb", true},
	} {
		if got := Excluded(root, filepath.Join(root, filepath.FromSlash(test.path)), []string{test.pattern}); got != test.want {
			t.Errorf("Excluded(%q, %q) = %t, want %t", test.pattern, test.path, got, test.want)
		}
	}
}

func TestDiscoverySkipsExcludedERBRoot(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	if err := os.Mkdir(erb, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(erb, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(erb, 0o755) })
	if _, err := os.ReadDir(erb); err == nil {
		t.Skip("unreadable directory permissions are not enforced")
	}
	for _, pattern := range []string{"ERB", "ERB/**", "E?B/**"} {
		result, err := discoverSourcesResult(root, []string{pattern}, model.TriUnknown, model.TriEnabled, "emuera-em")
		if err != nil || result.incomplete || len(result.issues) != 0 || len(result.files) != 0 {
			t.Fatalf("excluded %q result=%#v err=%v", pattern, result, err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, ".eracheckignore"), []byte("ERB/**\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	result, err := discoverSourcesResult(root, nil, model.TriUnknown, model.TriEnabled, "emuera-em")
	if err != nil || result.incomplete || len(result.issues) != 0 || len(result.files) != 0 {
		t.Fatalf("ignore-file result=%#v err=%v", result, err)
	}
	if err := os.Remove(filepath.Join(root, ".eracheckignore")); err != nil {
		t.Fatal(err)
	}
	result, err = discoverSourcesResult(root, nil, model.TriEnabled, model.TriEnabled, "emuera-em")
	if err != nil || !result.incomplete || len(result.issues) != 1 || result.issues[0].path != erb {
		t.Fatalf("unexcluded root result=%#v err=%v", result, err)
	}
}

func TestExplicitSourceExclusionsTrimWhitespace(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "main.erb")
	writeTestSource(t, file)
	files, err := DiscoverSources(root, []string{" main.erb "})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 {
		t.Fatalf("whitespace-padded exclude matched %v", files)
	}
}

func TestDiscoverSourcesNormalizesWindowsExcludeSeparators(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "nested", "main.erb")
	writeTestSource(t, path)
	files, err := DiscoverSources(root, []string{`nested\*.erb`})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 {
		t.Fatalf("Windows-style exclude matched no files: %v", files)
	}
}

func TestDiscoverSourcesReportsDanglingIgnoreSymlink(t *testing.T) {
	root := t.TempDir()
	writeTestSource(t, filepath.Join(root, "main.erb"))
	if err := os.Symlink("missing", filepath.Join(root, ".eracheckignore")); err != nil {
		t.Fatal(err)
	}
	if _, err := DiscoverSources(root, nil); err == nil {
		t.Fatal("dangling .eracheckignore symlink was treated as missing")
	}
}

func TestDiscoverSourcesRejectsInvalidExcludePatterns(t *testing.T) {
	root := t.TempDir()
	for _, pattern := range []string{"", "[", "../outside", "inside/../../outside", "/absolute", `\absolute`, `C:\absolute`} {
		if _, err := DiscoverSources(root, []string{pattern}); err == nil {
			t.Errorf("pattern %q was accepted", pattern)
		}
	}
}

func TestDiscoverSourcesUsesRuntimeERBRoot(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	if err := os.Mkdir(erb, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestSource(t, filepath.Join(root, "outside.erb"))
	header := filepath.Join(erb, "a.erh")
	body := filepath.Join(erb, "b.erb")
	writeTestSource(t, body)
	writeTestSource(t, header)
	got, err := DiscoverSources(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{header, body}; !reflect.DeepEqual(got, want) {
		t.Fatalf(discoverSourcesFormat, got, want)
	}
}

func TestDiscoverSourcesRejectsCaseInsensitiveERBRootCollision(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"ERB", "erb"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o755); err != nil {
			if os.IsExist(err) {
				t.Skip("filesystem does not allow case-distinct directory names")
			}
			t.Fatal(err)
		}
	}
	if _, err := DiscoverSources(root, nil); err == nil || !strings.Contains(err.Error(), "multiple case-insensitive ERB roots") {
		t.Fatalf("collision error = %v", err)
	}
}

func TestDiscoverSourcesHonorsSearchSubdirectoryOnlyForERBRoot(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	writeTestSource(t, filepath.Join(erb, "main.erb"))
	writeTestSource(t, filepath.Join(erb, "nested", "skip.erb"))
	got, err := DiscoverSources(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != filepath.Join(erb, "main.erb") {
		t.Fatalf("default discovery = %v", got)
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeffサブディレクトリを検索する:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = DiscoverSources(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1] != filepath.Join(erb, "nested", "skip.erb") {
		t.Fatalf("recursive discovery = %v", got)
	}
}

func TestDiscoverSourcesLoadsDirectHashERBDirectoriesWithoutRecursion(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	main := filepath.Join(erb, "main.erb")
	patch := filepath.Join(erb, "#patch", "patch.erb")
	header := filepath.Join(erb, "#patch", "ignored.erh")
	nested := filepath.Join(erb, "#patch", "nested", "ignored.erb")
	for _, path := range []string{main, patch, header, nested} {
		writeTestSource(t, path)
	}

	got, err := DiscoverSources(root, nil, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{patch, main}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("default hash-directory discovery = %v, want %v", got, want)
	}
	common, err := discoverSourcesResult(root, nil, model.TriDisabled, model.TriDisabled, "common")
	if err != nil {
		t.Fatal(err)
	}
	if !common.sourceSetAmbiguous || !common.optionalSources[patch] || !reflect.DeepEqual(common.files, want) {
		t.Fatalf("common hash-directory discovery = %#v, ambiguous=%t", common.files, common.sourceSetAmbiguous)
	}
}

func TestDiscoverSourcesKeepsArbitraryDirectoriesRecursive(t *testing.T) {
	root := t.TempDir()
	writeTestSource(t, filepath.Join(root, "nested", "main.erb"))
	got, err := DiscoverSources(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != filepath.Join(root, "nested", "main.erb") {
		t.Fatalf("arbitrary directory discovery = %v", got)
	}
}

func TestDiscoverSourcesResolvesOnlyTheRootSymlink(t *testing.T) {
	target := t.TempDir()
	main := filepath.Join(target, "nested", "main.erb")
	writeTestSource(t, main)
	other := t.TempDir()
	writeTestSource(t, filepath.Join(other, "outside.erb"))
	if err := os.Symlink(other, filepath.Join(target, "nested", "linked")); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	root := filepath.Join(parent, "project")
	if err := os.Symlink(target, root); err != nil {
		t.Fatal(err)
	}

	got, err := DiscoverSources(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(target, "nested", "linked", "outside.erb"), main}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("root symlink discovery = %v, want %v", got, want)
	}
}

func TestDiscoverSourcesPrioritizesHashDirectoriesAfterHeaders(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	paths := []string{
		filepath.Join(erb, "z", "body.erb"),
		filepath.Join(erb, "a", "#patch", "body.erb"),
		filepath.Join(erb, "a", "main.erb"),
		filepath.Join(erb, "a", "#patch", "header.erh"),
	}
	for _, path := range paths {
		writeTestSource(t, path)
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Search subfolders:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := DiscoverSources(root, nil, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		filepath.Join(erb, "a", "#patch", "header.erh"),
		filepath.Join(erb, "a", "#patch", "body.erb"),
		filepath.Join(erb, "a", "main.erb"),
		filepath.Join(erb, "z", "body.erb"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hash-directory order = %v, want %v", got, want)
	}
}

func TestDiscoverSourcesFollowsRuntimeUnsortedDirectoryOrder(t *testing.T) {
	for _, test := range []struct {
		engine    string
		rootFirst bool
	}{
		{"emuera-em", true},
		{"emuera-1824", false},
	} {
		root := t.TempDir()
		erb := filepath.Join(root, "ERB")
		for _, relative := range []string{"root.erb", filepath.Join("a", "nested.erb"), filepath.Join("z", "nested.erb")} {
			writeTestSource(t, filepath.Join(erb, relative))
		}
		if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeffサブディレクトリを検索する:YES\n読み込み順をファイル名順にソートする:NO\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := DiscoverSources(root, nil, test.engine)
		if err != nil {
			t.Fatal(err)
		}
		rootFile := filepath.Join(erb, "root.erb")
		want := map[string]bool{rootFile: true, filepath.Join(erb, "a", "nested.erb"): true, filepath.Join(erb, "z", "nested.erb"): true}
		rootIndex := 0
		if !test.rootFirst {
			rootIndex = len(want) - 1
		}
		if len(got) != len(want) || got[rootIndex] != rootFile {
			t.Fatalf("%s unsorted order = %v", test.engine, got)
		}
		for _, path := range got {
			if !want[path] {
				t.Fatalf("%s unexpected or duplicate path: %v", test.engine, got)
			}
			delete(want, path)
		}
	}
}

func TestDiscoverSourcesSortWithFilenameOverridesRuntimeTraversal(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	for _, relative := range []string{"z.erb", filepath.Join("a", "nested.erb"), "a.erb"} {
		writeTestSource(t, filepath.Join(erb, relative))
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Search subfolders:YES\nSort filenames:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := DiscoverSources(root, nil, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(erb, "a.erb"), filepath.Join(erb, "z.erb"), filepath.Join(erb, "a", "nested.erb")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sorted order = %v, want %v", got, want)
	}
}

func TestDiscoverSourcesTreatsBackslashAsPOSIXFilename(t *testing.T) {
	if filepath.Separator == '\\' {
		t.Skip("backslash is a path separator")
	}
	for _, recursive := range []string{"NO", "YES"} {
		t.Run(recursive, func(t *testing.T) {
			root := t.TempDir()
			erb := filepath.Join(root, "ERB")
			first := filepath.Join(erb, `a\inc.erb`)
			last := filepath.Join(erb, "z.erb")
			writeTestSource(t, first)
			writeTestSource(t, last)
			writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Search subfolders:"+recursive+"\nSort filenames:YES\n")
			got, err := DiscoverSources(root, nil, "emuera-em")
			if err != nil || !reflect.DeepEqual(got, []string{first, last}) {
				t.Fatalf("files=%q err=%v", got, err)
			}
			result, err := discoverSourcesResult(root, nil, model.TriEnabled, model.TriEnabled, "emuera-em")
			if err != nil || result.orderAmbiguous {
				t.Fatalf("order=%#v err=%v", result.order, err)
			}
		})
	}
}

func TestDiscoveryMarksLoaderOrderUncertainWithoutSort(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.erb", "z.erb"} {
		writeTestSource(t, filepath.Join(root, name))
	}
	result, err := discoverSourcesResult(root, nil, model.TriDisabled, model.TriDisabled, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if !result.orderAmbiguous {
		t.Fatalf("loader order was treated as definite: %#v", result.files)
	}
}

func TestDiscoveryMarksLoaderOrderUncertainForCollatedNames(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.erb", "B.erb"} {
		writeTestSource(t, filepath.Join(root, name))
	}
	result, err := discoverSourcesResult(root, nil, model.TriDisabled, model.TriEnabled, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if !result.orderAmbiguous {
		t.Fatalf("collation-sensitive order was treated as definite: %#v", result.files)
	}
}

func TestDiscoveryKeepsLoaderOrderExactForSimpleSortedNames(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.erb", "z.erb"} {
		writeTestSource(t, filepath.Join(root, name))
	}
	result, err := discoverSourcesResult(root, nil, model.TriDisabled, model.TriEnabled, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if result.orderAmbiguous {
		t.Fatalf("simple sorted order was widened: %#v", result.files)
	}
}

func TestDiscoveryIgnoresExtensionCaseForLoaderOrder(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.ERB", "z.ERB"} {
		writeTestSource(t, filepath.Join(root, name))
	}
	result, err := discoverSourcesResult(root, nil, model.TriDisabled, model.TriEnabled, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if result.orderAmbiguous {
		t.Fatalf("extension case widened loader order: %#v", result.files)
	}
}

func TestDiscoveryMarksPunctuationSensitiveLoaderOrder(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a-use.erb", "a_use.erb"} {
		writeTestSource(t, filepath.Join(root, name))
	}
	result, err := discoverSourcesResult(root, nil, model.TriDisabled, model.TriEnabled, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if !result.orderAmbiguous {
		t.Fatalf("punctuation-sensitive order was treated as definite: %#v", result.files)
	}
}

func TestDiscoveryKeepsHashDirectoryOrderUncertain(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ERB")
	left := filepath.Join(root, "foo#1", "a.erb")
	right := filepath.Join(root, "bar#2", "z.erb")
	if sourceLoaderOrderPairAudited(left, right, root, "emuera-em", true) {
		t.Fatalf("different hash directories were treated as ordered: %s, %s", left, right)
	}
	if !sourceLoaderOrderPairAudited(filepath.Join(root, "foo#1", "a.erb"), filepath.Join(root, "foo#1", "z.erb"), root, "emuera-em", true) {
		t.Fatal("same hash directory lost its deterministic sibling order")
	}
	left = filepath.Join(root, "a", "#patch", "first.erb")
	right = filepath.Join(root, "o", "#patch", "second.erb")
	if sourceLoaderOrderPairAudited(left, right, root, "emuera-em", true) || !sourceLoaderOrderAmbiguous([]string{left, right}, root, model.TriEnabled, "emuera-em", true) {
		t.Fatal("nested hash directories were treated as sorted")
	}
}

func TestSourceLoaderOrderSimpleAgreesWithPairChecks(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ERB")
	for _, paths := range [][]string{
		{filepath.Join(root, "a.erb"), filepath.Join(root, "ab.ERB"), filepath.Join(root, "a1.erb")},
		{filepath.Join(root, "part_0001.erb"), filepath.Join(root, "part_0002.erb")},
		{filepath.Join(root, "#patch", "a.erb"), filepath.Join(root, "#patch", "z.erb")},
	} {
		if ambiguous, known := sourceLoaderOrderSimple(paths, root); !known || ambiguous || sourceLoaderOrderAmbiguous(paths, root, model.TriEnabled, "emuera-em", true) {
			t.Fatalf("simple sibling order was not certified: %v", paths)
		}
		for i := range paths {
			for j := i + 1; j < len(paths); j++ {
				if !sourceLoaderOrderPairAudited(paths[i], paths[j], root, "emuera-em", true) {
					t.Fatalf("simple order disagrees with pair: %s, %s", paths[i], paths[j])
				}
			}
		}
	}
	paths := []string{filepath.Join(root, "part.erb"), filepath.Join(root, "part_1.erb")}
	if ambiguous, known := sourceLoaderOrderSimple(paths, root); !known || !ambiguous || !sourceLoaderOrderAmbiguous(paths, root, model.TriEnabled, "emuera-em", true) {
		t.Fatal("punctuation after a filename prefix lost its uncertainty")
	}
	paths = []string{filepath.Join(root, "part#0001.erb"), filepath.Join(root, "part#0002.erb")}
	if _, known := sourceLoaderOrderSimple(paths, root); known || !sourceLoaderOrderAmbiguous(paths, root, model.TriEnabled, "emuera-em", true) {
		t.Fatal("hash filename uncertainty was lost")
	}
	paths = []string{filepath.Join(root, "-.erb"), filepath.Join(root, "-0.erb"), filepath.Join(root, "-a-.erb")}
	if ambiguous, known := sourceLoaderOrderSimple(paths, root); !known || !ambiguous {
		t.Fatal("a nonadjacent prefix pair lost its uncertainty")
	}
	paths = []string{filepath.Join(root, "a.erb"), filepath.Join(root, "a", "b.erb")}
	if ambiguous, known := sourceLoaderOrderSimple(paths, root); known && !ambiguous || !sourceLoaderOrderAmbiguous(paths, root, model.TriEnabled, "emuera-em", true) {
		t.Fatal("file/directory prefix conflict lost its uncertainty")
	}
	paths = []string{filepath.Join(root, "a", "one.erb"), filepath.Join(root, "b", "two.erb"), filepath.Join(root, "z.erb")}
	if ambiguous, known := sourceLoaderOrderSimple(paths, root); !known || ambiguous || sourceLoaderOrderAmbiguous(paths, root, model.TriEnabled, "emuera-em", true) {
		t.Fatal("ordinary paths in different directories were not audited")
	}
	paths = []string{filepath.Join(root, "a", "one.erb"), filepath.Join(root, "az0", "two.erb"), filepath.Join(root, "az1.erb")}
	if ambiguous, known := sourceLoaderOrderSimple(paths, root); known && !ambiguous || !sourceLoaderOrderAmbiguous(paths, root, model.TriEnabled, "emuera-em", true) {
		t.Fatal("directory prefix hidden by a nearer sorted name was missed")
	}
	paths = []string{filepath.Join(root, "a.erb"), filepath.Join(root, "a.0.ERB"), filepath.Join(root, "z", "file.erb")}
	if ambiguous, known := sourceLoaderOrderSimple(paths, root); !known || !ambiguous {
		t.Fatal("file extensions obscured an uncertain basename suffix")
	}
	var candidates []string
	for _, first := range []string{"a", "ab", "abc", "b", "b1"} {
		candidates = append(candidates, filepath.Join(root, first+".erb"))
		for _, second := range []string{"a", "ab", "b"} {
			candidates = append(candidates, filepath.Join(root, first, second+".erb"))
		}
	}
	for i, left := range candidates {
		for _, right := range candidates[i+1:] {
			ambiguous, known := sourceLoaderOrderSimple([]string{left, right}, root)
			if known && ambiguous == sourceLoaderOrderPairAudited(left, right, root, "emuera-em", true) {
				t.Fatalf("simple order disagrees with pair: %s, %s", left, right)
			}
		}
	}
}

func TestLoaderOrderSeparatesHashDirectoryPriority(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ERB")
	path := func(parts ...string) string { return filepath.Join(append([]string{root}, parts...)...) }
	for _, test := range []struct {
		name     string
		paths    []string
		engine   string
		gameRoot bool
		want     bool
	}{
		{"sorted groups", []string{path("#patch", "a.erb"), path("#patch", "b.erb"), path("c.erb"), path("d.erb")}, "emuera-em", true, false},
		{"uncertain filename", []string{path("#patch", "a.erb"), path("#patch", "a-1.erb"), path("z.erb")}, "emuera-em", true, true},
		{"different hash directories", []string{path("#one", "a.erb"), path("#two", "b.erb"), path("c.erb")}, "emuera-em", true, true},
		{"hash filename", []string{path("#patch", "a#1.erb"), path("#patch", "a#2.erb"), path("c.erb")}, "emuera-em", true, true},
		{"legacy ordering", []string{path("#patch", "a.erb"), path("c.erb")}, "emuera-1824", true, true},
		{"common ordering", []string{path("#patch", "a.erb"), path("c.erb")}, "common", true, true},
		{"non-game root", []string{path("#patch", "a.erb"), path("c.erb")}, "emuera-em", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := sourceLoaderOrderAmbiguous(test.paths, root, model.TriEnabled, test.engine, test.gameRoot)
			if got != test.want {
				t.Fatalf("order ambiguity = %t, want %t", got, test.want)
			}
		})
	}
	if filepath.Separator != '\\' {
		paths := []string{path("#patch", "z.erb"), path("a.erb"), path(`\a.erb`)}
		if !sourceLoaderOrderAmbiguous(paths, root, model.TriEnabled, "emuera-em", true) {
			t.Fatal("POSIX backslash basename was not considered in pairwise order auditing")
		}
	}
}

func TestCommonLoaderOrderAccountsForRuntimeTraversal(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	for _, path := range []string{filepath.Join(erb, "a.erb"), filepath.Join(erb, "z", "x.erb")} {
		writeTestSource(t, path)
	}
	result, err := discoverSourcesResult(root, nil, model.TriEnabled, model.TriEnabled, "common")
	if err != nil {
		t.Fatal(err)
	}
	if !result.orderAmbiguous || !sourceLoaderOrdersDiffer(result.order) {
		t.Fatalf("different runtime traversal orders were treated as definite: %#v", result.order.orders)
	}
	header1, header2, source := "a.erh", "b.erh", "main.erb"
	order := sourceOrderResult{orders: [][]string{{header1, header2, source}, {header2, header1, source}}}
	if sourceLoaderOrdersDiffer(order) {
		t.Fatal("header order alone changed the ERB-order result")
	}
	root = t.TempDir()
	erb = filepath.Join(root, "ERB")
	for _, name := range []string{"a.erb", "b.erb"} {
		writeTestSource(t, filepath.Join(erb, name))
	}
	result, err = discoverSourcesResult(root, nil, model.TriEnabled, model.TriEnabled, "common")
	if err != nil || result.orderAmbiguous {
		t.Fatalf("identical runtime traversal orders lost certainty: %#v, %v", result.order.orders, err)
	}
}

func TestDiscoveryKeepsIgnorablePrefixOrderUncertain(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ERB")
	if sourceLoaderOrderPairAudited(filepath.Join(root, "a.erb"), filepath.Join(root, "a\u00ad.erb"), root, "emuera-em", true) {
		t.Fatal("ignorable prefix order was treated as deterministic")
	}
	if !sourceLoaderOrderPairAudited(filepath.Join(root, "a.erb"), filepath.Join(root, "ab.erb"), root, "emuera-em", true) {
		t.Fatal("ASCII prefix order lost deterministic evidence")
	}
}

func TestDiscoveryOrderAlternativesUseTheDiscoveredFileSet(t *testing.T) {
	root := t.TempDir()
	paths := []string{
		filepath.Join(root, "a.erh"),
		filepath.Join(root, "B.erh"),
		filepath.Join(root, "nested", "main.erb"),
	}
	for _, path := range paths {
		writeTestSource(t, path)
	}
	result, err := discoverSourcesResult(root, nil, model.TriDisabled, model.TriEnabled, "common")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.order.orders) != 2 {
		t.Fatalf("order alternatives = %#v", result.order.orders)
	}
	want := map[string]bool{}
	for _, path := range result.files {
		if want[path] {
			t.Fatalf("discovered duplicate file: %v", result.files)
		}
		want[path] = true
	}
	for index, order := range result.order.orders {
		if len(order) != len(want) {
			t.Fatalf("order %d length = %d, want %d: %v", index, len(order), len(want), order)
		}
		got := map[string]bool{}
		for _, path := range order {
			if got[path] {
				t.Fatalf("order %d repeats %s: %v", index, path, order)
			}
			got[path] = true
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("order %d set = %#v, want %#v", index, got, want)
		}
	}
}

func TestDiscoverSourcesRejectsUnknownSearchSettingForGameRoot(t *testing.T) {
	root := t.TempDir()
	writeTestSource(t, filepath.Join(root, "ERB", "main.erb"))
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeffサブディレクトリを検索する:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "EMUERA.CONFIG"), []byte("\ufeffサブディレクトリを検索する:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DiscoverSources(root, nil); err == nil || !strings.Contains(err.Error(), "SearchSubdirectory") {
		t.Fatalf("unknown search setting error = %v", err)
	}
}

func TestDiscoverSourcesAppliesIgnorePatterns(t *testing.T) {
	root := t.TempDir()
	keep := filepath.Join(root, "keep.erb")
	writeTestSource(t, keep)
	writeTestSource(t, filepath.Join(root, "skip.erb"))
	if err := os.WriteFile(filepath.Join(root, ".eracheckignore"), []byte("skip.erb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := DiscoverSources(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{keep}; !reflect.DeepEqual(got, want) {
		t.Fatalf(discoverSourcesFormat, got, want)
	}
}

func TestDiscoverSourcesAllowsMissingIgnoreFile(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "main.erb")
	writeTestSource(t, file)
	got, err := DiscoverSources(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{file}; !reflect.DeepEqual(got, want) {
		t.Fatalf(discoverSourcesFormat, got, want)
	}
}

func TestDiscoverSourcesRejectsUnreadableIgnoreFile(t *testing.T) {
	root := t.TempDir()
	writeTestSource(t, filepath.Join(root, "main.erb"))
	path := filepath.Join(root, ".eracheckignore")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := DiscoverSources(root, nil)
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("DiscoverSources() error = %v, want error containing %q", err, path)
	}
}

func TestDiscoverSourcesRecognizesCaseInsensitiveExtensionsAndHeaderPriority(t *testing.T) {
	root := t.TempDir()
	headers := []string{
		filepath.Join(root, "a.ERH"),
		filepath.Join(root, "b.eRh"),
	}
	bodies := []string{
		filepath.Join(root, "m.ErB"),
		filepath.Join(root, "z.ERB"),
	}
	for _, path := range append(headers, bodies...) {
		writeTestSource(t, path)
	}
	got, err := DiscoverSources(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := append(headers, bodies...); !reflect.DeepEqual(got, want) {
		t.Fatalf("mixed-case sources = %v, want %v", got, want)
	}
}

func TestDiscoverSourcesAcceptsUppercaseSingleFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "MAIN.ERB")
	writeTestSource(t, path)
	got, err := DiscoverSources(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{path}; !reflect.DeepEqual(got, want) {
		t.Fatalf("uppercase single source = %v, want %v", got, want)
	}
}

func writeTestSource(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}
