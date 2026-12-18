package engine

import (
	"crypto/sha256"
	"fmt"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	"strings"
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func localSummaryFunction(name, header string, body ...string) SummaryFunction {
	function := SummaryFunction{
		Name: name, Header: header, DefinitionIdentity: fmt.Sprintf("/fixture/%s.erb:1", strings.ToLower(name)),
		SourceLineCount: len(body), DefinitionEndLine: len(body) + 1,
	}
	for index, source := range body {
		digest := sha256.Sum256([]byte(source))
		function.SourceLines = append(function.SourceLines, proofsource.FunctionLine{
			Index: index, Identity: fmt.Sprintf("/fixture/%s.erb:%d", strings.ToLower(name), index+2),
			EndLine: index + 2, Source: source, SHA256: fmt.Sprintf("%x", digest), Active: true,
		})
		trimmed := strings.TrimSpace(source)
		command, _ := sourceCommand(trimmed)
		if command != "" && !strings.HasPrefix(trimmed, ";") && !strings.HasPrefix(command, "#") {
			function.CFG.Nodes = append(function.CFG.Nodes, graph.Node{Source: source})
		}
	}
	return function
}

func TestSummaryReturnUsesSourceBoundAssignedLocal(t *testing.T) {
	function := localSummaryFunction("LOCAL_RETVAL", "@LOCAL_RETVAL(ARG)",
		"#DIM DYNAMIC RETVAL", "IF ARG == 0", "RETVAL = 7", "ELSE", "RETVAL = 9", "ENDIF", "RETURNF RETVAL")
	function.Parameters = []string{"ARG"}
	function.RefParameters = []bool{false}
	function.ClaimMayReturn, function.ClaimReturn, function.ClaimPure = true, Interval(7, 9), false
	fields := VerifySummaryFields([]SummaryFunction{function}, nil)[function.Name]
	if fields&SummaryReturnValue == 0 {
		t.Fatalf("assigned-local return was not certified: %09b", fields)
	}
}

func TestSummaryReturnRejectsLocalMissingOnOnePath(t *testing.T) {
	function := localSummaryFunction("PARTIAL_LOCAL", "@PARTIAL_LOCAL(ARG)",
		"#DIM DYNAMIC RETVAL", "IF ARG", "RETVAL = 7", "ENDIF", "RETURNF RETVAL")
	function.Parameters = []string{"ARG"}
	function.RefParameters = []bool{false}
	function.ClaimMayReturn, function.ClaimReturn, function.ClaimPure = true, Constant(7), false
	fields := VerifySummaryFields([]SummaryFunction{function}, nil)[function.Name]
	if fields&SummaryReturnValue != 0 {
		t.Fatalf("partial local write certified a return value: %09b", fields)
	}
}

func TestSummaryReturnDoesNotRecoverAfterUnknownPath(t *testing.T) {
	function := SummaryFunction{
		Name: "UNKNOWN_BRANCH", Header: "@UNKNOWN_BRANCH(ARG)",
		Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF ARG"},
			{Source: "RETURNF ARG"},
			{Source: "ELSE"},
			{Source: "RETURNF 7"},
			{Source: "ENDIF"},
		}},
		ClaimMayReturn: true, ClaimReturn: Constant(7), ClaimPure: false,
	}
	fields := VerifySummaryFields([]SummaryFunction{function}, nil)[function.Name]
	if fields&SummaryReturnValue != 0 {
		t.Fatalf("known branch recovered a return claim after an unknown return: %09b", fields)
	}
}

func TestSummaryAssignedFormalDoesNotCertifyOriginalReturnExpression(t *testing.T) {
	function := SummaryFunction{
		Name: "ASSIGNED_FORMAL", Header: "@ASSIGNED_FORMAL(ARG)",
		Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "ARG = 7"},
			{Source: "RETURNF ARG"},
		}},
		ClaimMayReturn: true, ClaimReturn: Constant(7),
		ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true,
	}
	fields := VerifySummaryFields([]SummaryFunction{function}, nil)[function.Name]
	if fields&SummaryReturnValue == 0 {
		t.Fatalf("assigned formal value was not certified: %09b", fields)
	}
	if fields&(SummaryReturnExpression|SummaryDependencies) != 0 {
		t.Fatalf("stale original-formal expression was certified: %09b", fields)
	}
}

func TestSummaryLocalFactsExcludeAliasedAndSpecialStorage(t *testing.T) {
	function := localSummaryFunction("ALIASED", "@ALIASED(X,Y)",
		"#DIM REF X", "#DIM REF Y", "#DIM CHARADATA DATA", "#DIM DYNAMIC SAFE")
	function.Parameters = []string{"X", "Y"}
	function.RefParameters = []bool{true, true}
	locals := summarySourceLocalVariables(function)
	if locals["X"] || locals["Y"] || locals["DATA"] || !locals["SAFE"] {
		t.Fatalf("local fact set retained aliased or special storage: %#v", locals)
	}
}

func TestSummaryLocalFactsRejectDuplicateOrNonDynamicDeclarations(t *testing.T) {
	for _, body := range [][]string{
		{"#DIM DYNAMIC X", "#DIM DYNAMIC X", "X = 7", "RETURNF X"},
		{"#DIM X", "X = 7", "RETURNF X"},
		{"#DIM DYNAMIC X, 2", "X = 7", "RETURNF X"},
	} {
		function := localSummaryFunction("DECLARATION", "@DECLARATION", body...)
		if locals := summarySourceLocalVariables(function); locals["X"] {
			t.Fatalf("non-private, ambiguous, or array declaration became a scalar local: %q, %#v", body, locals)
		}
	}
}

func TestSummaryLocalFactsIgnoreSkippedDeclarationsAndRejectConditionalOnes(t *testing.T) {
	function := localSummaryFunction("SKIPPED_DECL", "@SKIPPED_DECL", "#DIM DYNAMIC X", "X = 7", "RETURNF X")
	function.SourceLines[0].Active = false
	if summarySourceLocalVariables(function)["X"] {
		t.Fatal("skipped declaration authorized a local fact")
	}
	function.SourceLines[0].Active = true
	function.SourceLines[0].Ambiguous = true
	if summarySourceLocalVariables(function)["X"] {
		t.Fatal("ambiguous conditional declaration authorized a local fact")
	}
}

func TestSummaryRefWriteInvalidatesPotentialAliases(t *testing.T) {
	function := SummaryFunction{
		Name: "REF_ALIAS", Header: "@REF_ALIAS(X,Y)",
		Parameters: []string{"X", "Y"}, RefParameters: []bool{true, true},
		GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration("globals.erh:1", "#DIM GLOBAL G")},
		CFG:                graph.CFGCertificate{Nodes: []graph.Node{{Source: "X = 0"}}},
	}
	states := map[string]summaryState{}
	program := compileSummaryProgram(function, states, newSummaryExpressionCache())
	context := summaryPostContext{
		function: function, program: program, states: states,
		globals: summaryGlobalDeclarations(function.GlobalDeclarations),
		locals:  summaryFunctionLocalReturnFacts(program, function), hasRef: true, detailed: true,
	}
	in := summaryPostValues{
		refs:     map[int]value.Value{0: Constant(1), 1: Constant(2)},
		detailed: summaryDetailedValues{globals: map[string]value.Value{"G": Constant(3)}},
	}
	out := transferSummaryPostValue(0, context, in)
	if out.refs[0] != Constant(0) || len(out.refs) != 1 || len(out.detailed.globals) != 0 {
		t.Fatalf("REF write retained an aliased post fact: %#v", out)
	}
}

func TestSummaryGlobalElementWriteDropsBareArrayFact(t *testing.T) {
	function := SummaryFunction{
		Name: "GLOBAL_ALIAS", Header: "@GLOBAL_ALIAS",
		GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration("globals.erh:1", "#DIM GLOBAL G, 2")},
		CFG:                graph.CFGCertificate{Nodes: []graph.Node{{Source: "G = 7"}, {Source: "G:0 = 9"}, {Source: "RETURNF G"}}},
		ClaimMayReturn:     true, ClaimReturn: Constant(7), ClaimGlobalValues: map[string]value.Value{"G": Constant(7)},
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)[function.Name]
	if verified.Fields&SummaryReturnValue != 0 || verified.Globals["G"] {
		t.Fatal("element-zero write retained a stale bare-array fact")
	}
}

func TestSummaryLocalFlowKeepsOnlyReturnDependencies(t *testing.T) {
	function := localSummaryFunction("DEPENDENCY", "@DEPENDENCY",
		"#DIM DYNAMIC RETVAL", "#DIM DYNAMIC UNUSED", "RETVAL = 7", "UNUSED = 9", "RETURNF RETVAL")
	program := compileSummaryProgram(function, nil, newSummaryExpressionCache())
	locals := summaryFunctionLocalReturnFacts(program, function)
	if !locals["RETVAL"] || locals["UNUSED"] {
		t.Fatalf("summary local facts = %#v, want only RETVAL", locals)
	}
}

func TestSummaryLocalFactsAreInvalidatedByMutators(t *testing.T) {
	for _, test := range []struct {
		source   string
		fallback bool
	}{
		{"VARSET USER_X, 9", false},
		{"INC USER_X", false},
		{"CALL UNKNOWN", true},
	} {
		t.Run(test.source, func(t *testing.T) {
			function := localSummaryFunction("MUTATE", "@MUTATE", "#DIM DYNAMIC USER_X", test.source)
			states := map[string]summaryState{}
			program := compileSummaryProgram(function, states, newSummaryExpressionCache())
			if len(program.operations) != 1 || (program.unsupported || program.operations[0].unknownCall) != test.fallback {
				t.Fatalf("unexpected compiled path: %#v", program)
			}
			context := summaryPostContext{function: function, program: program, states: states, locals: summarySourceLocalVariables(function)}
			out := transferSummaryPostValue(0, context, summaryPostValues{locals: map[string]value.Value{"USER_X": Constant(0)}})
			if _, ok := out.locals["USER_X"]; ok {
				t.Fatalf("mutation preserved stale local fact: %#v", out.locals)
			}
		})
	}
}

func TestSummaryLocalReturnRejectsArrayElementBaseAlias(t *testing.T) {
	for _, index := range []string{"0", "ARG"} {
		t.Run(index, func(t *testing.T) {
			function := localSummaryFunction("ARRAY_ALIAS", "@ARRAY_ALIAS(ARG)",
				"#DIM DYNAMIC X", "X = 7", "X:"+index+" = 9", "RETURNF X")
			function.Parameters = []string{"ARG"}
			function.RefParameters = []bool{false}
			function.ClaimMayReturn, function.ClaimReturn = true, Constant(7)
			fields := VerifySummaryFields([]SummaryFunction{function}, nil)[function.Name]
			if fields&SummaryReturnValue != 0 {
				t.Fatalf("base local value survived indexed write: %09b", fields)
			}
		})
	}
}

func TestSummaryLocalReturnRejectsAliasedREFFacts(t *testing.T) {
	refs := SummaryFunction{
		Name: "REF_ALIAS", Header: "@REF_ALIAS(USER_X,USER_Y)", ReturnDirective: "#FUNCTION",
		Parameters: []string{"USER_X", "USER_Y"}, RefParameters: []bool{true, true},
		Declarations: []string{"#DIM REF USER_X,0", "#DIM REF USER_Y,0"},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "USER_Y:0 = 1"}, {Source: "USER_X:0 = 0"}, {Source: "RETURNF USER_Y:0"},
		}}, ClaimMayReturn: true, ClaimReturn: Constant(1), RequestCapability: true,
	}
	verified := VerifySummaryClaims([]SummaryFunction{refs}, nil)[refs.Name]
	if !verified.Capability.Valid() {
		t.Fatalf("REF fixture could not issue a capability: fields=%#x", verified.Fields)
	}
	if verified.Fields&SummaryReturnValue != 0 {
		t.Fatalf("aliased REF return was certified as a constant: %09b", verified.Fields)
	}
}

func TestSummarySourceLocalEvidenceRejectsMissingOrMutatedLines(t *testing.T) {
	function := localSummaryFunction("SOURCE", "@SOURCE", "#DIM DYNAMIC RETVAL", "RETVAL = 7", "RETURNF RETVAL")
	declarations, ok := summaryFunctionSourceDeclarations(function)
	if !ok || len(declarations) != 1 {
		t.Fatalf("source declarations = %#v, %v", declarations, ok)
	}
	mutations := []func(*SummaryFunction){
		func(candidate *SummaryFunction) { candidate.SourceLines = candidate.SourceLines[1:] },
		func(candidate *SummaryFunction) { candidate.SourceLines[0].Identity = "/elsewhere/file.erb:2" },
		func(candidate *SummaryFunction) { candidate.SourceLines[0].SHA256 = strings.Repeat("0", 64) },
		func(candidate *SummaryFunction) { candidate.SourceLines[1].Index++ },
		func(candidate *SummaryFunction) { candidate.CFG.Nodes[0].Source = "RETVAL = 8" },
		func(candidate *SummaryFunction) { candidate.DefinitionEndLine-- },
	}
	for index, mutate := range mutations {
		candidate := function
		candidate.SourceLines = append([]proofsource.FunctionLine(nil), function.SourceLines...)
		candidate.CFG.Nodes = append([]graph.Node(nil), function.CFG.Nodes...)
		mutate(&candidate)
		if _, ok := summaryFunctionSourceDeclarations(candidate); ok {
			t.Fatalf("mutation %d preserved complete source authentication", index)
		}
	}
}

func TestSummaryReturnUsesStringExpressionAssignment(t *testing.T) {
	function := localSummaryFunction("LOCAL_STRING", "@LOCAL_STRING",
		"#DIMS DYNAMIC USER_S", "USER_S '= \"ab\"", "RETURNF USER_S")
	function.StringReturn = true
	function.ReturnDirective = "#FUNCTIONS"
	function.ClaimMayReturn, function.ClaimReturn = true, String("ab")
	fields := VerifySummaryFields([]SummaryFunction{function}, nil)[function.Name]
	if fields&SummaryReturnValue == 0 {
		t.Fatalf("string local return was not certified: %09b", fields)
	}
}
