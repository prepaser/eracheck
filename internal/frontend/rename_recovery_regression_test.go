package frontend

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestRenameCascadesByRuntimeProfile(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Use _Rename.csv file:YES\nUseRenameFile:YES\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "_Rename.csv"), "[[B]],A\nFOO,B\n")
	writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), "@[[A]]\nRETURN\n@MAIN\nCALL FOO\nRETURN\n")
	for _, test := range []struct {
		engine string
		want   bool
	}{
		{"emuera-em", true},
		{"emuera-1824", false},
		{"common", false},
	} {
		t.Run(test.engine, func(t *testing.T) {
			result, err := Load(Request{Root: root, Engine: test.engine})
			if err != nil {
				t.Fatal(err)
			}
			semantics := semantic.Analyze(result.Project, model.Config{Engine: test.engine, World: "closed"})
			found := false
			for _, issue := range append(result.Candidates, semantics.Candidates...) {
				found = found || issue.Code == "ERA100"
			}
			if found != test.want {
				t.Fatalf("ERA100 = %v, want %v; frontend=%v semantic=%v", found, test.want, result.Candidates, semantics.Candidates)
			}
		})
	}
}

func TestRenameAlternativesDifferMatchesWholeSource(t *testing.T) {
	fragments := []string{"", "plain", "[]", "[[A]]", "[[B]]", "[[A]][[B]]", "[[[[A]]"}
	for _, value := range []string{"", "text", "[[B]]", "[", "]"} {
		modern := model.RenameTable{Entries: map[string]string{"A": value, "B": "TARGET"}}
		legacy := modern
		legacy.Legacy, legacy.Order = true, []string{"A", "B"}
		alternatives := []model.RenameTable{modern, legacy}
		for _, first := range fragments {
			for _, second := range fragments {
				for _, separator := range []string{"\n", "\r", "\r\n"} {
					source := first + separator + second
					want := modern.Apply(source) != legacy.Apply(source)
					if got := renameAlternativesDiffer(source, modern, alternatives); got != want {
						t.Fatalf("source %q, value %q: got %t, want %t", source, value, got, want)
					}
				}
			}
		}
	}
}

func TestRenameContinuationAndLocalLabelRemainPossible(t *testing.T) {
	for _, test := range []struct {
		name, source, code string
	}{
		{"continued-header", "{\n@\n[[A]]_SUFFIX\n}\nRETURN\n@MAIN\nCALL FOO_SUFFIX\nRETURN\n", "ERA100"},
		{"local-label", "@MAIN\nGOTO FOO_SUFFIX\nRETURN\n$[[A]]_SUFFIX\nRETURN\n", "ERA101"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Use _Rename.csv file:YES\nUseRenameFile:YES\n")
			writeFrontendFile(t, filepath.Join(root, "CSV", "_Rename.csv"), "FOO,A,IGNORED\n")
			writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), test.source)
			result, err := Load(Request{Root: root, Engine: "common"})
			if err != nil {
				t.Fatal(err)
			}
			semantics := semantic.Analyze(result.Project, model.Config{Engine: "common", World: "closed"})
			for _, issue := range append(result.Candidates, semantics.Candidates...) {
				if issue.Code == test.code {
					t.Fatalf("unexpected diagnostic: %v", issue)
				}
			}
		})
	}
}

func TestStraySkipEndConsumesConditionalMatch(t *testing.T) {
	for _, source := range []string{
		"@MAIN\n[IF MISSING]\n[SKIPEND]\n[ENDIF]\nPRINTV 1/0\nRETURN\n",
		"@MAIN\n[SKIPSTART]\n[IF_DEBUG]\n[SKIPEND]\n[SKIPEND]\nPRINTV 1/0\nRETURN\n",
	} {
		file, _ := preprocessFixture(source, Request{Defines: map[string]bool{"FEATURE": true}})
		for _, line := range file.Lines {
			if file.StatementAt(line.Statement).Command == "PRINTV" && line.Analyze {
				t.Fatal("unmatched SKIPEND re-enabled the conditional body")
			}
		}
	}
}

func TestUndecodableCSVMarksIncompleteAuxiliaryData(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), "@MAIN\nRETURN\n")
	path := filepath.Join(root, "CSV", "Item.csv")
	writeFrontendFile(t, path, string([]byte{0xff, 0xfe, 0}))
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IncompleteAuxiliaryData || !result.Project.SourcesComplete() {
		t.Fatalf("incomplete auxiliary=%v complete sources=%v", result.IncompleteAuxiliaryData, result.Project.SourcesComplete())
	}
}

func TestApplyRenameLineMatchesLegacy(t *testing.T) {
	for _, first := range []string{"", "text", "[", "]", "[[B]]", "a[[A]]"} {
		table := model.RenameTable{Legacy: true, Order: []string{"A", "B"}, Entries: map[string]string{"A": first, "B": "value"}}
		for _, left := range []string{"", "x", "[", "[[A]]", "[[B]]", "[[UNKNOWN]]"} {
			for _, right := range []string{"", "]", "[[A]]", "[[B]]", "x"} {
				source := left + right
				if got, want := applyRenameLine(table, source), table.Apply(source); got != want {
					t.Fatalf("%q with A=%q: got %q, want %q", source, first, got, want)
				}
			}
		}
	}
}

func TestPlainRenamePrint(t *testing.T) {
	for _, test := range []struct {
		source string
		want   bool
	}{
		{"PRINTS \"plain\"", true},
		{"PRINTS \"[[B]]\"", true},
		{"PRINTS @\"plain\"", false},
		{"PRINTS \"a\\\\tb\"", false},
		{"PRINTS \"a\"+TOSTR(++USER_X)+\"b\"", false},
		{"PRINTS \"a\",\"b\"", false},
		{"PRINTSL \"plain\"", true},
		{"PRINTS \"a\tb\"", false},
	} {
		if got := plainRenamePrint(test.source, model.DefaultSyntaxPolicy()); got != test.want {
			t.Errorf("%q: got %t, want %t", test.source, got, test.want)
		}
	}
}
