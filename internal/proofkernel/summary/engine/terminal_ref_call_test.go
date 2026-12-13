package engine

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func TestTerminalRefAliasesShareWrites(t *testing.T) {
	e := terminalRefEvaluator{
		function: SummaryFunction{NamePolicy: policy.DefaultNamePolicy()},
		refs:     map[string]terminalRefStorage{"A": {base: "TABLE", kind: IntegerValue, sizes: []int{2}}, "B": {base: "TABLE", kind: IntegerValue, sizes: []int{2}}, "C": {base: "OTHER", kind: IntegerValue, sizes: []int{2}}},
		values:   map[string]Value{"$ARRAY:TABLE:1": Constant(8), "$ARRAY:OTHER:1": Constant(4)},
	}
	key, ok := e.target("A:1")
	if !ok {
		t.Fatal("failed to resolve REF target")
	}
	e.values[key] = Constant(0)
	value, status, kind := e.eval("10 / B:1")
	if status != syntax.ConstantFault || kind != "zero" {
		t.Fatalf("aliased read: %v, %v, %s", value, status, kind)
	}
	value, status, _ = e.eval("C:1")
	if status != syntax.ConstantKnown || value != Constant(4) {
		t.Fatalf("disjoint read: %v, %v", value, status)
	}
	if _, ok := e.target("A:2"); ok {
		t.Fatal("accepted out-of-bounds target")
	}
}

func TestRefNumericCallSourceAliases(t *testing.T) {
	texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "#DIM USER_OTHER,2", "RETURN", "@USER_F(USER_A,USER_B)", "#FUNCTION", "#DIM REF USER_A", "#DIM REF USER_B", "USER_A:1=USER_A:1-7", "RETURNF 1/USER_B:1"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	authority := NewCFGAuthority(context, nil)
	facts := map[string]Value{"$ARRAY:USER_TABLE:1": Constant(7), "$ARRAY:USER_OTHER:1": Constant(3)}
	got, _, writes := RefCallForSource(authority, "CALLER", "CALL USER_F(USER_TABLE,USER_TABLE)", facts)
	if got.Completion != expr.CompletionFailed || got.Fault.Kind != "zero" || writes["$ARRAY:USER_TABLE:1"] != Constant(0) {
		t.Fatalf("aliased outcome = %#v, writes %v", got, writes)
	}
	got, value, writes := RefCallForSource(authority, "CALLER", "CALL USER_F(USER_TABLE,USER_OTHER)", facts)
	if got.Completion != expr.CompletionNormal || value != Constant(0) || writes["$ARRAY:USER_TABLE:1"] != Constant(0) || len(writes) != 1 {
		t.Fatalf("disjoint outcome = %#v, value %v, writes %v", got, value, writes)
	}
}

func TestRefNumericCallGlobalAlias(t *testing.T) {
	for _, body := range [][]string{
		{"USER_A:1=0", "RETURNF 1/USER_TABLE:1"},
		{"USER_TABLE:1=0", "RETURNF 1/USER_A:1"},
	} {
		texts := []string{"@CALLER()", "RETURN", "@USER_F(USER_A)", "#FUNCTION", "#DIM REF USER_A", body[0], body[1]}
		lines := make([]proofsource.Line, len(texts))
		for i, text := range texts {
			lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
		}
		global := proofsource.Line{ID: 100, Line: 1, EndLine: 1, Text: "#DIM USER_TABLE,2", Active: true}
		reader := cfgAuthorityReader{paths: []string{"MAIN.ERB", "VARS.ERH"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines, "VARS.ERH": {global}}}
		context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
		authority := NewCFGAuthority(context, nil)
		got, _, writes := RefCallForSource(authority, "CALLER", "CALL USER_F(USER_TABLE)", map[string]Value{"$ARRAY:USER_TABLE:1": Constant(7)})
		context.Release()
		if got.Completion != expr.CompletionFailed || got.Fault.Kind != "zero" || writes["$ARRAY:USER_TABLE:1"] != Constant(0) {
			t.Fatalf("body %v: outcome %#v, writes %v", body, got, writes)
		}
	}
}

func TestRefNumericCallGlobalScalarAndShadow(t *testing.T) {
	for _, tc := range []struct {
		local string
		want  expr.Completion
	}{{"", expr.CompletionFailed}, {"#DIM USER_G", expr.CompletionUnknown}} {
		texts := []string{"@CALLER()"}
		if tc.local != "" {
			texts = append(texts, tc.local)
		}
		texts = append(texts, "RETURN", "@USER_F(USER_A)", "#FUNCTION", "#DIM REF USER_A", "USER_A=0", "RETURNF 1/USER_G")
		lines := make([]proofsource.Line, len(texts))
		for i, text := range texts {
			lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
		}
		global := proofsource.Line{ID: 100, Line: 1, EndLine: 1, Text: "#DIM USER_G", Active: true}
		reader := cfgAuthorityReader{paths: []string{"MAIN.ERB", "VARS.ERH"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines, "VARS.ERH": {global}}}
		context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
		got, _, _ := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_G)", map[string]Value{"USER_G": Constant(7)})
		context.Release()
		if got.Completion != tc.want {
			t.Fatalf("local %q: outcome %#v", tc.local, got)
		}
	}
}

func TestRefNumericCallKnownBranch(t *testing.T) {
	texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "RETURN", "@USER_F(USER_A)", "#FUNCTION", "#DIM REF USER_A", "IF USER_A:1", "USER_A:1=0", "ELSE", "USER_A:1=1", "ENDIF", "RETURNF 1/USER_A:1"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	authority := NewCFGAuthority(context, nil)
	for _, tc := range []struct {
		initial int
		want    expr.Completion
	}{{7, expr.CompletionFailed}, {0, expr.CompletionNormal}} {
		got, _, _ := RefCallForSource(authority, "CALLER", "CALL USER_F(USER_TABLE)", map[string]Value{"$ARRAY:USER_TABLE:1": Constant(tc.initial)})
		if got.Completion != tc.want {
			t.Fatalf("initial %d: outcome %#v", tc.initial, got)
		}
	}
}
