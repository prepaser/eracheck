package frontend

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestRenameProfileRowDisagreement(t *testing.T) {
	for _, test := range []struct {
		engine string
		want   bool
	}{
		{"common", false},
		{"emuera-1824", false},
		{"emuera-em", true},
	} {
		t.Run(test.engine, func(t *testing.T) {
			root := t.TempDir()
			writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Use _Rename.csv file:YES\nUseRenameFile:YES\n")
			writeFrontendFile(t, filepath.Join(root, "CSV", "_Rename.csv"), "FOO,ALIAS,IGNORED\n")
			writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), "@[[ALIAS]]\nRETURN\n@MAIN\nCALL FOO\nRETURN\n")
			loaded, err := Load(Request{Root: root, Engine: test.engine})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, issue := range loaded.Candidates {
				found = found || issue.Code == "ERA055"
			}
			if found != test.want {
				t.Fatalf("invalid header diagnostic = %v, want %v; candidates=%v", found, test.want, loaded.Candidates)
			}
		})
	}
}

func TestAmbiguousSourceBoundsAndAliases(t *testing.T) {
	for _, test := range []struct {
		name, engine string
		files        map[string]string
		source       string
		code         string
		want         bool
	}{
		{"size-collision", "common", map[string]string{"VariableSize.csv": "CFLAG,2000\n", "VARIABLESIZE.CSV": "CFLAG,3000\n", "CFLAG.csv": "1500,NAME\n"}, "@MAIN\nRETURN\n", "ERA158", false},
		{"size-absent", "common", map[string]string{"CFLAG.csv": "1500,NAME\n"}, "@MAIN\nRETURN\n", "ERA158", true},
		{"alias-common", "common", map[string]string{"Item.csv": "0,NAME,10\n", "Item.als": "0,KEY\n"}, "@F(ARG=ITEMPRICE:\"KEY\")\nRETURN\n", "ERA176", false},
		{"alias-collision", "emuera-em", map[string]string{"Item.csv": "0,NAME,10\n", "Item.als": "0,KEY\n", "ITEM.ALS": "0,KEY\n"}, "@F(ARG=ITEMPRICE:\"KEY\")\nRETURN\n", "ERA176", false},
		{"alias-absent", "emuera-em", map[string]string{"Item.csv": "0,NAME,10\n"}, "@F(ARG=ITEMPRICE:\"KEY\")\nRETURN\n", "ERA176", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			for name, contents := range test.files {
				writeFrontendFile(t, filepath.Join(root, "CSV", name), contents)
			}
			writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), test.source)
			loaded, err := Load(Request{Root: root, Engine: test.engine})
			if err != nil {
				t.Fatal(err)
			}
			result := semantic.Analyze(loaded.Project, model.Config{Engine: test.engine})
			found := false
			for _, issue := range append(loaded.Candidates, result.Candidates...) {
				found = found || issue.Code == test.code
			}
			if found != test.want {
				t.Fatalf("%s diagnostic = %v, want %v; frontend=%v semantic=%v", test.code, found, test.want, loaded.Candidates, result.Candidates)
			}
		})
	}
}

func TestRenameFoldMatchesEqualFold(t *testing.T) {
	values := []string{"K", "k", "K", "S", "s", "ſ", "Σ", "σ", "ς", "abc", "aBc", "ı", "i"}
	for _, left := range values {
		for _, right := range values {
			if got, want := renameFold(left) == renameFold(right), strings.EqualFold(left, right); got != want {
				t.Fatalf("fold equality of %q and %q = %v, want %v", left, right, got, want)
			}
		}
	}
}

func TestCommonRenameKeepsAgreedRows(t *testing.T) {
	for _, test := range []struct {
		name, rename, source string
		code                 string
		want                 bool
	}{
		{"concatenated", "FOO,PREFIX\nOTHER,ALIAS,IGNORED\n", "@[[PREFIX]]_SUFFIX\nRETURN\n@MAIN\nCALL FOO_SUFFIX\nRETURN\n", "ERA100", false},
		{"comment encoding", "FOO,PREFIX\n;é\n", "@[[PREFIX]]_SUFFIX\nRETURN\n@MAIN\nCALL FOO_SUFFIX\nRETURN\n", "ERA100", false},
		{"overridden", "FOO,PREFIX\nBAR,PREFIX,IGNORED\n", "@[[PREFIX]]_SUFFIX\nRETURN\n@MAIN\nCALL BAR_SUFFIX\nRETURN\n", "ERA100", false},
		{"truly absent", "FOO,PREFIX\nOTHER,ALIAS,IGNORED\n", "@[[PREFIX]]_SUFFIX\nRETURN\n@MAIN\nCALL MISSING\nRETURN\n", "ERA100", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Use _Rename.csv file:YES\nUseRenameFile:YES\n")
			writeFrontendFile(t, filepath.Join(root, "CSV", "_Rename.csv"), test.rename)
			writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), test.source)
			loaded, err := Load(Request{Root: root, Engine: "common"})
			if err != nil {
				t.Fatal(err)
			}
			result := semantic.Analyze(loaded.Project, model.Config{Engine: "common", World: "closed"})
			found := false
			for _, issue := range append(loaded.Candidates, result.Candidates...) {
				found = found || issue.Code == test.code
			}
			if found != test.want {
				t.Fatalf("%s diagnostic = %v, want %v; frontend=%v semantic=%v", test.code, found, test.want, loaded.Candidates, result.Candidates)
			}
		})
	}
}

func TestCaseInsensitivePathResolvesCompleteCandidates(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "Item.csv"), "0,NAME,10\n")
	writeFrontendFile(t, filepath.Join(root, "csv", "Item.csv"), "0,NAME,10\n")
	paths, ambiguous, err := caseInsensitivePathsWithAmbiguity(root, "CSV/_fixed.config")
	if err != nil || ambiguous || len(paths) != 0 {
		t.Fatalf("absent suffix: paths=%v ambiguous=%v err=%v", paths, ambiguous, err)
	}
	writeFrontendFile(t, filepath.Join(root, "CSV", "_fixed.config"), "")
	paths, ambiguous, err = caseInsensitivePathsWithAmbiguity(root, "CSV/_fixed.config")
	if err != nil || !ambiguous || len(paths) != 1 {
		t.Fatalf("one suffix: paths=%v ambiguous=%v err=%v", paths, ambiguous, err)
	}
	writeFrontendFile(t, filepath.Join(root, "csv", "_fixed.config"), "")
	paths, ambiguous, err = caseInsensitivePathsWithAmbiguity(root, "CSV/_fixed.config")
	if err != nil || !ambiguous || len(paths) != 2 {
		t.Fatalf("two suffixes: paths=%v ambiguous=%v err=%v", paths, ambiguous, err)
	}
}

func TestCollidingCSVDirectoriesWithoutConfigRemainLoadable(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			writeFrontendFile(t, filepath.Join(root, "CSV", "Item.csv"), "0,NAME,10\n")
			writeFrontendFile(t, filepath.Join(root, "csv", "Item.csv"), "0,NAME,10\n")
			writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), "@F(ARG=ITEMPRICE:\"NAME\")\nRETURN\n@MAIN\nRETURN\n")
			loaded, err := Load(Request{Root: root, Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			result := semantic.Analyze(loaded.Project, model.Config{Engine: engine})
			for _, issue := range append(loaded.Candidates, result.Candidates...) {
				if issue.Code == "ERA000" || issue.Code == "ERA176" {
					t.Fatalf("unexpected diagnostic: %+v", issue)
				}
			}
		})
	}
}
