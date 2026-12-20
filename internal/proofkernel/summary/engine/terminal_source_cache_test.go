package engine

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestTerminalSourceCacheSnapshot(t *testing.T) {
	lines := []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_N", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	ctx := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	authority := NewCFGAuthority(ctx, nil)
	first, declarations, ok := terminalSource(authority, "MAIN")
	if !ok || len(declarations) != 1 {
		t.Fatalf("initial source = %#v, %v", declarations, ok)
	}
	second, _, ok := terminalSource(authority, "MAIN")
	if !ok || &first.SourceLines[0] != &second.SourceLines[0] {
		t.Fatal("source was not reused")
	}
	public, ok := CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("public source unavailable")
	}
	public.SourceLines[0].Source = "tampered"
	public.CFG.Nodes[0].Source = "tampered"
	public.Declarations[0] = "tampered"
	again, ok := CurrentSourceFunction(authority, "MAIN")
	if !ok || again.SourceLines[0].Source == "tampered" || again.CFG.Nodes[0].Source == "tampered" || again.Declarations[0] == "tampered" {
		t.Fatal("public source aliases the cache")
	}
	ctx.Release()
	if _, _, ok := terminalSource(authority, "MAIN"); ok {
		t.Fatal("released source remained usable")
	}
}

func TestSourceAdmissionCacheIsolation(t *testing.T) {
	lines := []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@USER_F(ARG)", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "RETURNF ARG", Active: true},
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	ctx := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	authority := NewCFGAuthority(ctx, nil)
	public, ok := CurrentSourceFunction(authority, "USER_F")
	if !ok || len(public.Parameters) != 1 || len(public.ParameterTargets) != 1 {
		t.Fatal("missing function parameters")
	}
	public.Parameters[0], public.ParameterTargets[0] = "USER_X", "USER_X"
	callee, _, ok := CurrentCallee(authority, "USER_F")
	if !ok || callee.Parameters[0] == "USER_X" {
		t.Fatal("caller changed cached parameters")
	}
	callee.CFG.Nodes[0].Source = "tampered"
	callee.SourceLines[0].Source = "tampered"
	header, ok := CurrentCalleeHeader(authority, "USER_F")
	if !ok || header.Source != "@USER_F(ARG)" || header.ReturnDirective != "#FUNCTION" || header.FunctionIdentity != public.CFG.FunctionIdentity {
		t.Fatalf("wrong callee header: %+v", header)
	}
	again, ok := CurrentSourceFunction(authority, "USER_F")
	if !ok || again.CFG.Nodes[0].Source == "tampered" || again.SourceLines[0].Source == "tampered" {
		t.Fatal("public callee aliases the cache")
	}
	first, ok := SourceCallAdmissionSignature(authority, "USER_F")
	if !ok || len(first.Kinds) != 1 {
		t.Fatalf("initial signature = %#v, %v", first, ok)
	}
	first.Kinds[0] = 0
	second, ok := SourceCallAdmissionSignature(authority, "USER_F")
	if !ok || second.Kinds[0] == 0 {
		t.Fatal("caller changed cached signature")
	}
	ctx.Release()
	if _, ok := CurrentCalleeHeader(authority, "USER_F"); ok {
		t.Fatal("released header remained usable")
	}
	if _, ok := SourceCallAdmissionSignature(authority, "USER_F"); ok {
		t.Fatal("released signature remained usable")
	}
}

func TestTerminalSourceUntrustedReader(t *testing.T) {
	lines := []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_N", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	ctx := graph.NewContext(proofsource.CompileDeclarations(reader))
	defer ctx.Release()
	authority := NewCFGAuthority(ctx, nil)
	if _, _, ok := terminalSource(authority, "MAIN"); !ok {
		t.Fatal("original source unavailable")
	}
	reader.files["MAIN.ERB"][1].Text = "#DIMS USER_N"
	if _, _, ok := terminalSource(authority, "MAIN"); ok {
		t.Fatal("changed source remained usable")
	}
}
