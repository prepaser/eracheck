package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestCheckCommandContextOrder(t *testing.T) {
	at := model.Location{File: semanticTestFile, Line: 2, Column: 1}
	issues := contracts.CheckCommandContext(at, "ADDDEFCHARA", true, true, true)
	if len(issues) != 3 || issues[0].Code != "ERA213" || issues[1].Code != "ERA213" || issues[2].Code != "ERA156" {
		t.Fatalf("unexpected issues: %+v", issues)
	}
	if issues := contracts.CheckCommandContext(at, "PRINTL", false, false, false); len(issues) != 0 {
		t.Fatalf("valid command got %+v", issues)
	}
}

func TestCommandTypeCheckRejectsAmbiguousForwardFunctionType(t *testing.T) {
	root := t.TempDir()
	source := "@VALUE\n#FUNCTIONS\nRETURNF \"text\"\n@MAIN\nRETURN VALUE()\n@VALUE\n#FUNCTION\nRETURNF 1\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Defines: map[string]bool{}})
	for _, candidate := range result.Candidates {
		if candidate.At.Line == 5 && candidate.Code == "ERA156" {
			t.Fatalf("ambiguous function type produced a contract diagnostic: %#v", candidate)
		}
	}
}

func TestSwapSilencesUncertainFormattedVariableTarget(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM VALUES,2\nSWAP VALUES:0,VALUES:@\"{INDEX}\"\nSWAP 1,VALUES:0\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	var lines []int
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA156" && candidate.Message == "SWAP requires two assignable variable targets" {
			lines = append(lines, candidate.At.Line)
		}
	}
	if len(lines) != 1 || lines[0] != 4 {
		t.Fatalf("SWAP target diagnostics = %v; candidates = %#v", lines, result.Candidates)
	}
}

func TestBitCommandSilencesUncertainFormattedVariableTarget(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM VALUES,2\nSETBIT VALUES:\\@ INDEX ? 0 # 1 \\@,0\nSETBIT 1,0\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	var lines []int
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA156" && candidate.Message == "SETBIT requires a variable target and at least one bit" {
			lines = append(lines, candidate.At.Line)
		}
	}
	if len(lines) != 1 || lines[0] != 4 {
		t.Fatalf("SETBIT target diagnostics = %v; candidates = %#v", lines, result.Candidates)
	}
}
