package engine

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestTerminalRefArrayRankAndAliasing(t *testing.T) {
	for _, tc := range []struct {
		name, declaration, ref, index, second string
		want                                  expr.Completion
	}{
		{"rank two alias", "#DIM USER_TABLE,2,3", "#DIM REF USER_A,0,0", "1:2", "USER_TABLE", expr.CompletionFailed},
		{"rank two disjoint", "#DIM USER_TABLE,2,3", "#DIM REF USER_A,0,0", "1:2", "USER_OTHER", expr.CompletionNormal},
		{"rank three alias", "#DIM USER_TABLE,2,3,4", "#DIM REF USER_A,0,0,0", "1:2:3", "USER_TABLE", expr.CompletionFailed},
		{"wrong rank", "#DIM USER_TABLE,2,3", "#DIM REF USER_A", "1", "USER_TABLE", expr.CompletionUnknown},
		{"missing index", "#DIM USER_TABLE,2,3", "#DIM REF USER_A,0,0", "1", "USER_TABLE", expr.CompletionUnknown},
		{"out of bounds", "#DIM USER_TABLE,2,3", "#DIM REF USER_A,0,0", "2:0", "USER_TABLE", expr.CompletionUnknown},
		{"oversized declaration", "#DIM USER_TABLE,2,500001", "#DIM REF USER_A,0,0", "1:2", "USER_TABLE", expr.CompletionUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refB := strings.Replace(tc.ref, "USER_A", "USER_B", 1)
			other := strings.Replace(tc.declaration, "USER_TABLE", "USER_OTHER", 1)
			texts := []string{"@CALLER()", tc.declaration, other, "RETURN", "@USER_F(USER_A,USER_B)", "#FUNCTION", tc.ref, refB, "USER_A:" + tc.index + "=0", "RETURNF 1/USER_B:" + tc.index}
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			facts := map[string]Value{"$ARRAY:USER_TABLE:" + tc.index: Constant(7), "$ARRAY:USER_OTHER:" + tc.index: Constant(3)}
			got, _, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,"+tc.second+")", facts)
			if got.Completion != tc.want {
				t.Fatalf("outcome %#v, writes %v", got, writes)
			}
		})
	}
}

func TestTerminalRefStringAliases(t *testing.T) {
	for _, tc := range []struct {
		name, second string
		want         Value
	}{
		{"alias", "USER_TABLE", String("changed")},
		{"disjoint", "USER_OTHER", String("other")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{
				"@CALLER()", "#DIMS USER_TABLE,2,3", "#DIMS USER_OTHER,2,3", "RETURN",
				"@USER_F(USER_A,USER_B)", "#FUNCTIONS", "#DIMS REF USER_A,0,0", "#DIMS REF USER_B,0,0",
				`USER_A:1:2 '= "changed"`, "RETURNF USER_B:1:2",
			}
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			facts := map[string]Value{"$ARRAY:USER_TABLE:1:2": String("before"), "$ARRAY:USER_OTHER:1:2": String("other")}
			got, result, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,"+tc.second+")", facts)
			if got.Completion != expr.CompletionNormal || result != tc.want || writes["$ARRAY:USER_TABLE:1:2"] != String("changed") {
				t.Fatalf("outcome %#v, value %v, writes %v", got, result, writes)
			}
		})
	}
}

func TestTerminalRefNestedCalls(t *testing.T) {
	for _, tc := range []struct {
		name, outerBody, innerBody, second string
		want                               expr.Completion
	}{
		{"nested write", `USER_N=USER_G(USER_A)
RETURNF 1/USER_B:1:2`, `USER_C:1:2=0
RETURNF 1`, "USER_TABLE", expr.CompletionFailed},
		{"nested disjoint", `USER_N=USER_G(USER_A)
RETURNF 1/USER_B:1:2`, `USER_C:1:2=0
RETURNF 1`, "USER_OTHER", expr.CompletionNormal},
		{"nested failure", "RETURNF USER_G(USER_A)", "RETURNF 1/USER_C:1:2", "USER_TABLE", expr.CompletionFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{"@CALLER()", "#DIM USER_TABLE,2,3", "#DIM USER_OTHER,2,3", "RETURN", "@USER_F(USER_A,USER_B)", "#FUNCTION", "#DIM REF USER_A,0,0", "#DIM REF USER_B,0,0", "#DIM USER_N"}
			texts = append(texts, strings.Split(tc.outerBody, "\n")...)
			texts = append(texts, "@USER_G(USER_C)", "#FUNCTION", "#DIM REF USER_C,0,0")
			texts = append(texts, strings.Split(tc.innerBody, "\n")...)
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			table := 7
			if tc.name == "nested failure" {
				table = 0
			}
			facts := map[string]Value{"$ARRAY:USER_TABLE:1:2": Constant(table), "$ARRAY:USER_OTHER:1:2": Constant(3)}
			got, _, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,"+tc.second+")", facts)
			if got.Completion != tc.want {
				t.Fatalf("outcome %#v, writes %v", got, writes)
			}
			if tc.name == "nested failure" && got.Fault.Line.Source != "RETURNF 1/USER_C:1:2" {
				t.Fatalf("lost nested fault source: %#v", got.Fault)
			}
		})
	}
}

func TestTerminalRefTargetSelectorFailure(t *testing.T) {
	for _, tc := range []struct {
		name, declaration, ref, source string
	}{
		{"one dimension", "#DIM USER_TABLE,2", "#DIM REF USER_A", "USER_A:(1/USER_N)=0"},
		{"later selector", "#DIM USER_TABLE,2,3", "#DIM REF USER_A,0,0", "USER_A:2:(1/USER_N)=0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{"@CALLER()", tc.declaration, "RETURN", "@USER_F(USER_A,USER_N)", "#FUNCTION", tc.ref, "#DIM USER_N", tc.source, "RETURNF 1"}
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			got, _, _ := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,0)", nil)
			if got.Completion != expr.CompletionFailed || got.Fault.Kind != "zero" || got.Fault.Line.Source != tc.source {
				t.Fatalf("outcome %#v", got)
			}
		})
	}
}

func TestTerminalStringRefNestedCalls(t *testing.T) {
	texts := []string{
		"@CALLER()", "#DIMS USER_TABLE,2,3", "RETURN",
		"@USER_F(USER_A)", "#FUNCTIONS", "#DIMS REF USER_A,0,0", "#DIM USER_N",
		"USER_N=USER_G(USER_A)", "RETURNF USER_A:1:2",
		"@USER_G(USER_B)", "#FUNCTION", "#DIMS REF USER_B,0,0", `USER_B:1:2 '= "changed"`, "RETURNF 1",
	}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	facts := map[string]Value{"$ARRAY:USER_TABLE:1:2": String("before")}
	got, result, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE)", facts)
	if got.Completion != expr.CompletionNormal || result != String("changed") || writes["$ARRAY:USER_TABLE:1:2"] != String("changed") {
		t.Fatalf("outcome %#v, result %v, writes %v", got, result, writes)
	}
}

func TestTerminalNestedRefToLocalScalar(t *testing.T) {
	for _, tc := range []struct {
		name, second string
		want         expr.Completion
	}{
		{"same local", "USER_X", expr.CompletionFailed},
		{"different local", "USER_Y", expr.CompletionNormal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{
				"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
				"@USER_F(USER_A)", "#FUNCTION", "#DIM REF USER_A", "#DIM USER_X", "#DIM USER_Y", "#DIM USER_TMP",
				"USER_X=7", "USER_Y=3", "USER_TMP=USER_G(USER_X," + tc.second + ")", "RETURNF 1/USER_Y",
				"@USER_G(USER_B,USER_C)", "#FUNCTION", "#DIM REF USER_B", "#DIM REF USER_C", "#DIM USER_X", "USER_X=19", "USER_B=0", "RETURNF 1/USER_C",
			}
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			got, _, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE)", nil)
			if got.Completion != tc.want || len(writes) != 0 {
				t.Fatalf("outcome %#v, leaked writes %v", got, writes)
			}
		})
	}
}

func TestTerminalNestedRefPureActual(t *testing.T) {
	texts := []string{
		"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
		"@USER_F(USER_A,USER_X)", "#FUNCTION", "#DIM REF USER_A", "#DIM USER_X",
		"RETURNF USER_G(USER_A,USER_X-1)",
		"@USER_G(USER_B,USER_Y)", "#FUNCTION", "#DIM REF USER_B", "#DIM USER_Y", "RETURNF 1/USER_Y",
	}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	got, _, _ := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,1)", nil)
	if got.Completion != expr.CompletionFailed || got.Fault.Line.Source != "RETURNF 1/USER_Y" {
		t.Fatalf("outcome %#v", got)
	}
}

func TestNestedRefConstructionBeforeArgumentFailure(t *testing.T) {
	texts := []string{
		"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
		"@USER_F(USER_A,USER_X)", "#FUNCTION", "#DIM REF USER_A", "#DIM USER_X",
		"RETURNF USER_G(USER_A,1/USER_X,USER_A)",
		"@USER_G(USER_B,USER_Y,USER_C)", "#FUNCTION", "#DIM REF USER_B", "#DIM USER_Y", "#DIM REF USER_C,0,0", "RETURNF 1",
	}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	got, _, _ := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,0)", nil)
	if got.Completion != expr.CompletionUnknown {
		t.Fatalf("claimed a runtime failure before invalid REF construction: %#v", got)
	}
}

func TestTerminalRefAmbiguousCallerDeclaration(t *testing.T) {
	texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "#DIM CONST USER_TABLE=1", "RETURN",
		"@USER_F(USER_A)", "#FUNCTION", "#DIM REF USER_A", "USER_A:1=0", "RETURNF 1/USER_A:1"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	got, _, _ := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE)", map[string]Value{"$ARRAY:USER_TABLE:1": Constant(7)})
	if got.Completion != expr.CompletionUnknown {
		t.Fatalf("accepted an ambiguous source declaration: %#v", got)
	}
}

func TestTerminalNestedRefCallActualEffects(t *testing.T) {
	for _, tc := range []struct {
		name, write, argument string
		want                  expr.Completion
		line                  string
	}{
		{"changed global", "0", "1", expr.CompletionFailed, "RETURNF 1/USER_GLOBAL"},
		{"safe global", "1", "1", expr.CompletionNormal, ""},
		{"actual failure", "1", "0", expr.CompletionFailed, "RETURNF 1/USER_Q"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
				"@USER_F(USER_A,USER_X)", "#FUNCTION", "#DIM REF USER_A", "#DIM USER_X",
				"RETURNF USER_G(USER_A,USER_H(USER_X))",
				"@USER_G(USER_B,USER_Y)", "#FUNCTION", "#DIM REF USER_B", "#DIM USER_Y", "RETURNF 1/USER_GLOBAL",
				"@USER_H(USER_Q)", "#FUNCTION", "#DIM USER_Q", "USER_GLOBAL=" + tc.write, "RETURNF 1/USER_Q",
			}
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			global := proofsource.Line{ID: 100, Line: 1, EndLine: 1, Text: "#DIM USER_GLOBAL", Active: true}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB", "VARS.ERH"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines, "VARS.ERH": {global}}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			facts := map[string]Value{"USER_GLOBAL": Constant(1)}
			got, _, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,"+tc.argument+")", facts)
			if got.Completion != tc.want || tc.line != "" && got.Fault.Line.Source != tc.line {
				t.Fatalf("outcome %#v, writes %v", got, writes)
			}
		})
	}
}

func TestTerminalNestedRefActualBindingBeforeEffects(t *testing.T) {
	texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
		"@USER_F(USER_A,USER_X)", "#FUNCTION", "#DIM REF USER_A", "#DIM USER_X",
		"RETURNF USER_G(USER_A,USER_H(USER_X),USER_A)",
		"@USER_G(USER_B,USER_Y,USER_C)", "#FUNCTION", "#DIM REF USER_B", "#DIM USER_Y", "#DIM REF USER_C,0,0", "RETURNF 1",
		"@USER_H(USER_Q)", "#FUNCTION", "#DIM USER_Q", "RETURNF 1/USER_Q",
	}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	got, _, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,0)", nil)
	if got.Completion != expr.CompletionUnknown || len(writes) != 0 {
		t.Fatalf("claimed an actual failure before invalid REF construction: %#v, writes %v", got, writes)
	}
}

func TestTerminalCallerRefActualEffects(t *testing.T) {
	for _, tc := range []struct {
		name, write, argument string
		want                  expr.Completion
		line                  string
	}{
		{"changed global", "0", "1", expr.CompletionFailed, "RETURNF 1/USER_GLOBAL"},
		{"safe global", "1", "1", expr.CompletionNormal, ""},
		{"actual failure", "1", "0", expr.CompletionFailed, "RETURNF 1/USER_Q"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
				"@USER_F(USER_A,USER_X)", "#FUNCTION", "#DIM REF USER_A", "#DIM USER_X", "RETURNF 1/USER_GLOBAL",
				"@USER_H(USER_Q)", "#FUNCTION", "#DIM USER_Q", "USER_GLOBAL=" + tc.write, "RETURNF 1/USER_Q"}
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			global := proofsource.Line{ID: 100, Line: 1, EndLine: 1, Text: "#DIM USER_GLOBAL", Active: true}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB", "VARS.ERH"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines, "VARS.ERH": {global}}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			facts := map[string]Value{"USER_GLOBAL": Constant(1)}
			got, _, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,USER_H("+tc.argument+"))", facts)
			if got.Completion != tc.want || tc.line != "" && got.Fault.Line.Source != tc.line {
				t.Fatalf("outcome %#v, writes %v", got, writes)
			}
		})
	}
}

func TestTerminalCallerNestedRefActualWrites(t *testing.T) {
	texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
		"@USER_F(USER_A,USER_X)", "#FUNCTION", "#DIM REF USER_A", "#DIM USER_X", "RETURNF 1/USER_A:1",
		"@USER_H(USER_B)", "#FUNCTION", "#DIM REF USER_B", "USER_B:1=0", "RETURNF 1"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	facts := map[string]Value{"$ARRAY:USER_TABLE:1": Constant(7)}
	got, _, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,USER_H(USER_TABLE))", facts)
	if got.Completion != expr.CompletionFailed || got.Fault.Line.Source != "RETURNF 1/USER_A:1" {
		t.Fatalf("outcome %#v, writes %v", got, writes)
	}
}

func TestTerminalCallerRefActualBindingBeforeEffects(t *testing.T) {
	texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
		"@USER_F(USER_A,USER_X,USER_C)", "#FUNCTION", "#DIM REF USER_A", "#DIM USER_X", "#DIM REF USER_C,0,0", "RETURNF 1",
		"@USER_H(USER_Q)", "#FUNCTION", "#DIM USER_Q", "RETURNF 1/USER_Q"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	got, _, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,USER_H(0),USER_TABLE)", nil)
	if got.Completion != expr.CompletionUnknown || len(writes) != 0 {
		t.Fatalf("claimed an actual failure before invalid REF construction: %#v, writes %v", got, writes)
	}
}

func TestTerminalRecursiveRefMethods(t *testing.T) {
	for _, tc := range []struct {
		name, parameter, body string
		want                  expr.Completion
	}{
		{"dynamic", "#DIM DYNAMIC USER_N", "IF USER_N==0\nRETURNF 1/USER_A:1\nENDIF\nRETURNF USER_F(USER_A,USER_N-1)", expr.CompletionFailed},
		{"static parameter", "#DIM USER_N", "IF USER_N==0\nRETURNF 1\nENDIF\nUSER_R=USER_F(USER_A,USER_N-1)\nIF USER_N==0\nRETURNF 1/USER_A:1\nENDIF\nRETURNF 1", expr.CompletionFailed},
		{"infinite", "#DIM DYNAMIC USER_N", "RETURNF USER_F(USER_A,USER_N)", expr.CompletionUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
				"@USER_F(USER_A,USER_N)", "#FUNCTION", "#DIM REF USER_A", tc.parameter, "#DIM USER_R"}
			texts = append(texts, strings.Split(tc.body, "\n")...)
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			facts := map[string]Value{"$ARRAY:USER_TABLE:1": Constant(0)}
			got, _, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,1)", facts)
			if got.Completion != tc.want {
				t.Fatalf("outcome %#v, writes %v", got, writes)
			}
		})
	}
}

func TestTerminalMutualRecursiveRefMethods(t *testing.T) {
	texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
		"@USER_F(USER_A,USER_N)", "#FUNCTION", "#DIM REF USER_A", "#DIM DYNAMIC USER_N",
		"IF USER_N==0", "RETURNF 7", "ENDIF", "RETURNF USER_G(USER_A,USER_N-1)",
		"@USER_G(USER_B,USER_M)", "#FUNCTION", "#DIM REF USER_B", "#DIM DYNAMIC USER_M",
		"IF USER_M==0", "RETURNF 1/USER_B:1", "ENDIF", "RETURNF USER_F(USER_B,USER_M-1)"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	authority := NewCFGAuthority(context, nil)
	facts := map[string]Value{"$ARRAY:USER_TABLE:1": Constant(0)}
	for _, tc := range []struct {
		source string
		want   expr.Completion
		result Value
	}{
		{"CALL USER_F(USER_TABLE,1)", expr.CompletionFailed, Value{}},
		{"CALL USER_F(USER_TABLE,2)", expr.CompletionNormal, Constant(7)},
	} {
		got, result, _ := RefCallForSource(authority, "CALLER", tc.source, facts)
		if got.Completion != tc.want || tc.want == expr.CompletionNormal && result != tc.result {
			t.Fatalf("%s: outcome %#v, result %v", tc.source, got, result)
		}
	}
}

func TestTerminalRecursiveRefDynamicAlias(t *testing.T) {
	texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
		"@USER_F(USER_A,USER_N)", "#FUNCTION", "#DIM REF USER_A", "#DIM DYNAMIC USER_N", "#DIM DYNAMIC USER_X", "#DIM DYNAMIC USER_R",
		"IF USER_N==0", "USER_A=0", "RETURNF 1", "ENDIF",
		"USER_X=7", "USER_R=USER_F(USER_X,USER_N-1)", "RETURNF 1/USER_X"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	got, _, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,1)", nil)
	if got.Completion != expr.CompletionFailed || got.Fault.Line.Source != "RETURNF 1/USER_X" || len(writes) != 0 {
		t.Fatalf("outcome %#v, writes %v", got, writes)
	}
}

func TestTerminalRefOptionalActual(t *testing.T) {
	texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
		"@USER_F(USER_A,USER_N=0)", "#FUNCTION", "#DIM REF USER_A", "#DIM USER_N", "RETURNF 1/USER_N"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	got, _, _ := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE)", nil)
	if got.Completion != expr.CompletionFailed || got.Fault.Line.Source != "RETURNF 1/USER_N" {
		t.Fatalf("outcome %#v", got)
	}
}

func TestTerminalRecursiveRefStaticAndDynamicLocal(t *testing.T) {
	for _, tc := range []struct {
		name, declaration string
		want              expr.Completion
	}{
		{"static shared", "#DIM USER_M", expr.CompletionFailed},
		{"dynamic separate", "#DIM DYNAMIC USER_M", expr.CompletionNormal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{"@CALLER()", "#DIM USER_TABLE,2", "RETURN",
				"@USER_F(USER_A,USER_N)", "#FUNCTION", "#DIM REF USER_A", "#DIM DYNAMIC USER_N", tc.declaration, "#DIM DYNAMIC USER_R",
				"IF USER_N==0", "USER_M=0", "RETURNF 1", "ENDIF",
				"USER_M=1", "USER_R=USER_F(USER_A,USER_N-1)", "RETURNF 1/USER_M"}
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			got, _, writes := RefCallForSource(NewCFGAuthority(context, nil), "CALLER", "CALL USER_F(USER_TABLE,1)", nil)
			if got.Completion != tc.want || len(writes) != 0 {
				t.Fatalf("outcome %#v, writes %v", got, writes)
			}
		})
	}
}
