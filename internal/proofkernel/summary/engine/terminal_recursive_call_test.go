package engine

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestRecursiveTerminalCall(t *testing.T) {
	for _, tc := range []struct {
		name    string
		texts   []string
		arg     int
		want    expr.Completion
		value   int
		fault   string
		globals map[string]int
		write   int
	}{
		{"self completed", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF N==0", "RETURNF 5", "ELSE", "RETURNF USER_F(N-1)+1", "ENDIF"}, 3, expr.CompletionNormal, 8, "", nil, 0},
		{"deep tail completed", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF N==0", "RETURNF 7", "ELSE", "RETURNF USER_F(N-1)", "ENDIF"}, 512, expr.CompletionNormal, 7, "", nil, 0},
		{"deep tail failed", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF N==0", "RETURNF 1/N", "ELSE", "RETURNF USER_F(N-1)", "ENDIF"}, 512, expr.CompletionFailed, 0, "zero", nil, 0},
		{"self failed", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF N==0", "RETURNF 1/N", "ELSE", "RETURNF USER_F(N-1)", "ENDIF"}, 3, expr.CompletionFailed, 0, "zero", nil, 0},
		{"mutual completed", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF N==0", "RETURNF 4", "ELSE", "RETURNF USER_H(N-1)", "ENDIF", "@USER_H(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF N==0", "RETURNF 7", "ELSE", "RETURNF USER_F(N-1)", "ENDIF"}, 3, expr.CompletionNormal, 7, "", nil, 0},
		{"state changes", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF USER_G==3", "RETURNF USER_G", "ELSE", "USER_G=USER_G+1", "RETURNF USER_F(N)", "ENDIF"}, 3, expr.CompletionNormal, 3, "", map[string]int{"USER_G": 0}, 3},
		{"nested branch", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF USER_H(N)==0", "RETURNF 1/N", "ELSE", "RETURNF 8", "ENDIF", "@USER_H(N)", "#FUNCTION", "#DIM DYNAMIC N", "RETURNF N"}, 0, expr.CompletionFailed, 0, "zero", nil, 0},
		{"nested branch returns", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF USER_H(N)==0", "RETURNF 1/N", "ELSE", "RETURNF 8", "ENDIF", "@USER_H(N)", "#FUNCTION", "#DIM DYNAMIC N", "RETURNF N"}, 3, expr.CompletionNormal, 8, "", nil, 0},
		{"dynamic locals isolated", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF N==0", "RETURNF 1", "ELSE", "RETURNF USER_F(N-1)+N", "ENDIF"}, 3, expr.CompletionNormal, 7, "", nil, 0},
		{"static locals shared", []string{"@USER_F(N)", "#FUNCTION", "#DIM N", "IF N==0", "RETURNF 1", "ELSE", "RETURNF USER_F(N-1)+N", "ENDIF"}, 3, expr.CompletionNormal, 1, "", nil, 0},
		{"branching recursion", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF N<=1", "RETURNF N", "ELSE", "RETURNF USER_F(N-1)+USER_F(N-2)", "ENDIF"}, 30, expr.CompletionNormal, 832040, "", nil, 0},
		{"changed statics are distinct", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "#DIM USER_C", "IF N==2", "USER_C=0", "RETURNF USER_F(1)+USER_F(1)", "ELSE", "USER_C=USER_C+1", "RETURNF USER_C", "ENDIF"}, 2, expr.CompletionNormal, 3, "", nil, 0},
		{"changed globals are distinct", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "IF N==0", "RETURNF USER_G", "ELSE", "USER_G=USER_G+1", "RETURNF USER_F(N-1)+USER_F(N-1)", "ENDIF"}, 2, expr.CompletionNormal, 10, "", map[string]int{"USER_G": 0}, 3},
		{"cycle unknown", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "RETURNF USER_F(N)"}, 3, expr.CompletionUnknown, 0, "", nil, 0},
		{"changing cycle unknown", []string{"@USER_F(N)", "#FUNCTION", "#DIM DYNAMIC N", "RETURNF USER_F(N+1)"}, 3, expr.CompletionUnknown, 0, "", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := make([]proofsource.Line, len(tc.texts))
			for i, text := range tc.texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			global := proofsource.Line{ID: 1000, Line: 1, EndLine: 1, Text: "#DIM USER_G", Active: true}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB", "VARS.ERH"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines, "VARS.ERH": {global}}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			out := CallMethod(NewCFGAuthority(context, nil), "USER_F", []Value{Constant(tc.arg)}, tc.globals)
			if tc.globals != nil && out.Completion == expr.CompletionNormal && out.Writes["USER_G"] != tc.write {
				t.Fatalf("writes = %v, want USER_G=%d", out.Writes, tc.write)
			}
			if out.Completion != tc.want || tc.want == expr.CompletionNormal && out.Value != Constant(tc.value) || tc.want == expr.CompletionFailed && out.Fault.Kind != tc.fault {
				t.Fatalf("outcome = %+v, want completion %v, value %d, fault %q", out, tc.want, tc.value, tc.fault)
			}
		})
	}
}

func TestRecursiveStringLocals(t *testing.T) {
	for _, tc := range []struct{ modifier, want string }{{"", "baa"}, {"DYNAMIC ", "bax"}} {
		texts := []string{"@USER_F(N,S)", "#FUNCTIONS", "#DIM DYNAMIC N", "#DIMS " + tc.modifier + "S", "IF N==0", `RETURNF "b"`, "ELSE", `RETURNF USER_F(N-1,"a")+S`, "ENDIF"}
		lines := make([]proofsource.Line, len(texts))
		for i, text := range texts {
			lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
		}
		reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
		context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
		got := CallMethod(NewCFGAuthority(context, nil), "USER_F", []Value{Constant(2), String("x")}, nil)
		context.Release()
		if got.Completion != expr.CompletionNormal || got.Value != String(tc.want) {
			t.Fatalf("modifier %q: got %+v, want %q", tc.modifier, got, tc.want)
		}
	}
}
