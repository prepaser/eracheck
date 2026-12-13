package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func analyzeSourceOrderProject(t *testing.T, sortFiles string, files []struct{ name, source string }) model.SemanticResult {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "ERB"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Sort filenames:"+sortFiles+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		path := filepath.Join(root, file.name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(file.source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: "emuera-em", ReservedMacroNames: contracts.ReservedMacroNames("emuera-em"),
		TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(),
		ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em", AnalysisLevel: "full", World: "closed"})
}

func hasSourceOrderDefaultDivision(result model.SemanticResult, file string) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && strings.HasSuffix(candidate.At.File, file) && strings.Contains(candidate.Message, "division or remainder by zero") {
			return true
		}
	}
	return false
}

func TestSourceOrderUnknownSuppressesCrossFileLoaderMutation(t *testing.T) {
	files := []struct{ name, source string }{
		{"ERB/global.ERH", "#DIM USER_X = 0\n"},
		{"ERB/z_read.ERB", "@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(USER_X-1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n"},
		{"ERB/a_write.ERB", "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\",++USER_X))\n#FUNCTION\nRETURNF ARG\n"},
	}
	result := analyzeSourceOrderProject(t, "NO", files)
	if hasSourceOrderDefaultDivision(result, "ERB/z_read.ERB") {
		t.Fatalf("ambiguous cross-file mutation became definite: %#v", result.Candidates)
	}
}

func TestSourceOrderSortedKeepsConfirmedLoaderMutation(t *testing.T) {
	files := []struct{ name, source string }{
		{"ERB/global.ERH", "#DIM USER_X = 0\n"},
		{"ERB/z_read.ERB", "@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(USER_X-1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n"},
		{"ERB/a_write.ERB", "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\",++USER_X))\n#FUNCTION\nRETURNF ARG\n"},
	}
	result := analyzeSourceOrderProject(t, "YES", files)
	if !hasSourceOrderDefaultDivision(result, "ERB/z_read.ERB") {
		t.Fatalf("sorted loader mutation was not confirmed: %#v", result.Candidates)
	}
}

func TestSourceOrderSameFileWriteKeepsConfirmedLoaderMutation(t *testing.T) {
	result := analyzeSourceOrderProject(t, "NO", []struct{ name, source string }{
		{"ERB/global.ERH", "#DIM USER_X = 0\n"},
		{"ERB/main.ERB", "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\",SETVAR(\"USER_X\",1)))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(USER_X-1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n"},
	})
	if !hasSourceOrderDefaultDivision(result, "ERB/main.ERB") {
		t.Fatalf("same-file loader write was lost: %#v", result.Candidates)
	}
}

func TestSourceOrderUnrelatedFileKeepsConfirmedDivision(t *testing.T) {
	result := analyzeSourceOrderProject(t, "NO", []struct{ name, source string }{
		{"ERB/global.ERH", "#DIM USER_X = 0\n"},
		{"ERB/z_read.ERB", "@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/USER_X))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n"},
		{"ERB/a_unrelated.ERB", "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\",1))\n#FUNCTION\nRETURNF ARG\n"},
	})
	if !hasSourceOrderDefaultDivision(result, "ERB/z_read.ERB") {
		t.Fatalf("unrelated file changed a confirmed divisor: %#v", result.Candidates)
	}
}
