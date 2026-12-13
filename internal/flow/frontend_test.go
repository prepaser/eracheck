package flow

import (
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"

	"os"
	"path/filepath"

	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestFrontendCollectorsReturnProjectDelta(t *testing.T) {
	p := projectIR{
		result:      &flowproof.WorkResult{},
		functions:   map[string]flowir.Function{"MIXED": {Name: "MiXeD"}},
		globalDecls: map[string]flowir.GlobalDecl{},
	}
	state := newFileState(&p, model.SourceFile{})
	context := stageContext{project: state.project, source: &state.source, result: state.Result()}
	symbols := scopeView{stageContext: context}
	if function, ok := symbols.Function("MIXED"); !ok || function.Name != "MiXeD" {
		t.Fatalf("functions = %#v", p.functions)
	}
	if global := symbols.Global("VALUE"); global.Count != 0 {
		t.Fatalf("globals = %#v", p.globalDecls)
	}
	structure := structureAnalyzer{stageContext: context}
	structure.FinishFile([]flowcfg.Block{{Kind: "IF", At: flowir.Location{File: "main.erb", Line: 4, Column: 1}}})
	if len(p.result.Diagnostics) != 0 || p.result.Errors != 0 {
		t.Fatalf("collector mutated project directly: %#v", p.result)
	}
	if len(state.delta.result.Diagnostics) != 1 || state.delta.result.Diagnostics[0].Code != "ERA023" || state.delta.result.Errors != 1 {
		t.Fatalf("collector delta = %#v", state.delta.result)
	}
	p.MergeFileDelta(state.delta)
	if len(p.result.Diagnostics) != 1 || p.result.Diagnostics[0].Code != "ERA023" || p.result.Diagnostics[0].Line != 4 || p.result.Errors != 1 {
		t.Fatalf("merged project diagnostics = %#v", p.result)
	}
}

func TestOrderedPassesPreserveFunctionAndReferenceOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "main.erb")
	if err := os.WriteFile(path, []byte("@FIRST\n#DIM VALUE\nVALUE = 1\nCALL SECOND\n@SECOND\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: path})
	if err != nil {
		t.Fatal(err)
	}
	result := &flowproof.WorkResult{}
	semantics := semantic.Analyze(loaded.Project, model.Config{})
	project := projectIR{
		result:              result,
		dynamicExpressions:  flowir.NewExprArena(),
		functions:           functionsFromSemantic(semantics),
		declarationValidity: declarationValidityFromSemantic(semantics),
		globalDecls:         map[string]flowir.GlobalDecl{},
		macros:              loaded.Project.MacroView(),
		variableSizes:       map[string][]int{},
		aliases:             map[string]map[string]int{},
	}
	file, ok := project.ParseFile(loaded.Project.SourceView()[0])
	if !ok {
		t.Fatal("parseFile failed")
	}
	if len(result.Diagnostics) != 0 {
		t.Fatalf("diagnostics = %#v", result.Diagnostics)
	}
	first, firstOK := file.Function(0)
	second, secondOK := file.Function(1)
	if file.FunctionCount() != 2 || !firstOK || !secondOK || first.Name != "FIRST" || second.Name != "SECOND" {
		t.Fatalf("functions = %d, first=%#v, second=%#v", file.FunctionCount(), first, second)
	}
	project.calls = callsFromSemantic(semantics)
	if len(project.calls) != 1 || project.calls[0].Fn != "FIRST" || project.calls[0].Target != "SECOND" {
		t.Fatalf("calls = %#v", project.calls)
	}
}
