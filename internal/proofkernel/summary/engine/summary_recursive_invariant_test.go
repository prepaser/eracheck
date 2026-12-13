package engine

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestRecursiveReturnInvariant(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []string
		want bool
	}{
		{"same value", []string{"IF USER_N==0", "RETURNF 7", "ELSE", "RETURNF USER_F(USER_N-1)", "ENDIF"}, true},
		{"different value", []string{"IF USER_N==0", "RETURNF 8", "ELSE", "RETURNF USER_F(USER_N-1)", "ENDIF"}, false},
		{"unknown return", []string{"IF USER_N==0", "RETURNF USER_N", "ELSE", "RETURNF USER_F(USER_N-1)", "ENDIF"}, false},
		{"without base", []string{"RETURNF USER_F(USER_N-1)"}, false},
		{"fallthrough", []string{"IF USER_N==0", "RETURNF 7", "ELSE", "PRINTL x", "ENDIF", "SIF USER_N", "RETURNF USER_F(USER_N-1)"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := append([]string{"@USER_F(USER_N)", "#FUNCTION", "#DIM DYNAMIC USER_N"}, tc.body...)
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			function, _, ok := CurrentCallee(NewCFGAuthority(context, nil), "USER_F")
			if !ok {
				t.Fatal("source not resolved")
			}
			function.RefParameters = summarySignatureRefs(function)
			function.ParameterDefaults, function.ParameterOptional = summarySourceParameterContracts(function)
			function.ClaimMayReturn, function.ClaimReturn = true, Constant(7)
			setup := newSummaryVerification([]SummaryFunction{function}, nil)
			function.Calls = setup.programs["USER_F"].calls
			verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["USER_F"]
			if got := verification.Fields&SummaryReturnValue != 0; got != tc.want {
				t.Fatalf("return certified = %v, fields = %b", got, verification.Fields)
			}
			if verification.NormalCompletion {
				t.Fatal("return invariant established normal completion")
			}
			if tc.want {
				function.ClaimReturn = Unknown()
				inferred := VerifySummaryClaims([]SummaryFunction{function}, nil)["USER_F"]
				if inferred.Fields&SummaryReturnValue == 0 || inferred.InferredReturn != Constant(7) || inferred.NormalCompletion {
					t.Fatalf("inferred return = %+v", inferred)
				}
				function.ClaimReturn = Constant(8)
				incorrect := VerifySummaryClaims([]SummaryFunction{function}, nil)["USER_F"]
				if incorrect.Fields&SummaryReturnValue != 0 || incorrect.InferredReturn.Tracked() {
					t.Fatalf("incorrect return claim certified: %+v", incorrect)
				}
				function.ClaimReturn = Unknown()
				function.CFG.Nodes = append([]graph.Node(nil), function.CFG.Nodes...)
				for i := range function.CFG.Nodes {
					if function.CFG.Nodes[i].Source == "RETURNF 7" {
						function.CFG.Nodes[i].Source = "RETURNF 8"
					}
				}
				forged := VerifySummaryClaims([]SummaryFunction{function}, nil)["USER_F"]
				if forged.Fields&SummaryReturnValue != 0 || forged.InferredReturn.Tracked() {
					t.Fatalf("forged CFG certified: %+v", forged)
				}
			}
		})
	}
}

func TestMutualRecursiveReturnInvariant(t *testing.T) {
	texts := []string{"@USER_F(USER_N)", "#FUNCTION", "#DIM DYNAMIC USER_N", "IF USER_N==0", "RETURNF 7", "ELSE", "RETURNF USER_G(USER_N-1)", "ENDIF", "@USER_G(USER_N)", "#FUNCTION", "#DIM DYNAMIC USER_N", "IF USER_N==0", "RETURNF 7", "ELSE", "RETURNF USER_F(USER_N-1)", "ENDIF"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer context.Release()
	authority := NewCFGAuthority(context, nil)
	functions := make([]SummaryFunction, 0, 2)
	for _, name := range []string{"USER_F", "USER_G"} {
		function, _, ok := CurrentCallee(authority, name)
		if !ok {
			t.Fatalf("%s not resolved", name)
		}
		function.RefParameters = summarySignatureRefs(function)
		function.ParameterDefaults, function.ParameterOptional = summarySourceParameterContracts(function)
		function.ClaimMayReturn, function.ClaimReturn = true, Constant(7)
		functions = append(functions, function)
	}
	setup := newSummaryVerification(functions, nil)
	for i := range functions {
		functions[i].Calls = setup.programs[functions[i].Name].calls
	}
	claims := VerifySummaryClaims(functions, nil)
	for _, function := range functions {
		result := claims[function.Name]
		if result.Fields&SummaryReturnValue == 0 || result.NormalCompletion {
			t.Fatalf("%s: fields %b, normal %t", function.Name, result.Fields, result.NormalCompletion)
		}
	}
}
