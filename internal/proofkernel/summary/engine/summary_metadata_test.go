package engine

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestSummaryMixedCaseParameterTypeUsesRuntimeProfile(t *testing.T) {
	for _, test := range []struct {
		profile value.EngineProfile
		syntax  policy.SyntaxPolicy
		kind    value.ValueKind
		known   bool
	}{
		{value.EngineEmueraEM, policy.SyntaxPolicy{}, value.IntegerValue, true},
		{value.EngineEmuera1824, policy.SyntaxPolicy{}, value.StringValue, true},
		{value.EngineCommon, policy.SyntaxPolicy{}, value.UnknownValue, false},
		{value.EngineEmueraEM, policy.SyntaxPolicy{Configured: true, CaseSensitive: true}, value.UnknownValue, false},
		{value.EngineEmuera1824, policy.SyntaxPolicy{Configured: true, CommandCaseSensitive: true}, value.UnknownValue, false},
	} {
		function := SummaryFunction{Profile: test.profile, SyntaxPolicy: test.syntax, Parameters: []string{"INPUT"}, Declarations: []string{"#dims INPUT"}}
		kinds := summaryParameterKinds(function)
		if len(kinds) != 1 || kinds[0] != test.kind {
			t.Fatalf("profile %v: kinds = %v", test.profile, kinds)
		}
		declaration, ok := normalCompletionDeclarationWithPolicy("#dims INPUT", function.NamePolicy, test.profile, function.SyntaxPolicy)
		if ok != test.known || declaration.name != "INPUT" || ok && declaration.kind != test.kind {
			t.Fatalf("profile %v: declaration = %+v, valid = %t", test.profile, declaration, ok)
		}
	}
}

func TestSummaryVerificationDuplicateNamesRecheckSignatures(t *testing.T) {
	valid := SummaryFunction{
		Name:               "F",
		DefinitionIdentity: "f.ERB:1",
		Header:             "@F(ARG)",
		Parameters:         []string{"ARG"},
		ParameterTargets:   []string{"ARG:0"},
		RefParameters:      []bool{false},
		ParameterDefaults:  []string{""},
		ParameterOptional:  []bool{true},
		CFG:                graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG"}}},
	}
	invalid := valid
	invalid.DefinitionIdentity = "f.ERB:2"
	invalid.Header = "@F(OTHER)"
	context := newSummaryVerification([]SummaryFunction{valid, invalid}, nil)
	if !context.signatureFor(valid) {
		t.Fatal("valid duplicate signature was rejected")
	}
	if context.signatureFor(invalid) {
		t.Fatal("mismatched duplicate signature was accepted")
	}
}

func TestSummaryRefRankComesFromDeclaration(t *testing.T) {
	for _, test := range []struct {
		source string
		rank   int
	}{
		{"#DIM REF ARG", 1}, {"#DIM DYNAMIC REF ARG,0", 1},
		{"#DIM REF ARG,0,0", 2}, {"#DIMS REF ARG", 0},
		{"#DIM REF GLOBAL ARG", 0}, {"#DIM CONST REF ARG", 0},
		{"#DIM REF ARG = 1", 0}, {"#DIM REF ARG, UNKNOWN", 0},
	} {
		function := SummaryFunction{Parameters: []string{"ARG"}, RefParameters: []bool{true}, Declarations: []string{test.source}}
		got := summaryReferenceDimensions(function)
		if len(got) != 1 || len(got[0]) != test.rank {
			t.Fatalf("%q: %v", test.source, got)
		}
	}
	if got := summaryReferenceDimensions(SummaryFunction{Parameters: []string{"ARG"}}); got != nil {
		t.Fatalf("value parameter allocated REF metadata: %v", got)
	}
}

func TestSummaryRefReturnRequiresSideEffectFreeDirectBody(t *testing.T) {
	for _, test := range []struct {
		sources   []string
		supported bool
	}{
		{[]string{"RETURNF INPUT:1"}, true},
		{[]string{"RETURNF 1 + (INPUT:1 > 0 ? INPUT:1 # 0)"}, true},
		{[]string{"RETURNF G(0)"}, false},
		{[]string{"RETURNF INPUT:G(0)"}, false},
		{[]string{"RETURNF INPUT:1 + G(0)"}, false},
		{[]string{"RETURNF ("}, false},
		{[]string{"", "; comment", "#DIM REF INPUT", "RETURNF INPUT:1"}, true},
		{[]string{"LOCAL = 1", "RETURNF INPUT:1"}, false},
		{[]string{"CALL OTHER", "RETURNF INPUT:1"}, false},
		{[]string{"IF ARG", "RETURNF INPUT:1", "ENDIF"}, false},
		{[]string{"RETURNF INPUT:1", "RETURNF INPUT:1"}, false},
		{[]string{"#FUNCTION"}, false},
	} {
		function := SummaryFunction{RefParameters: []bool{true}}
		for _, source := range test.sources {
			function.CFG.Nodes = append(function.CFG.Nodes, graph.Node{Source: source})
		}
		if got := summaryDirectRefReturn(function); got != test.supported {
			t.Fatalf("%v: %v", test.sources, got)
		}
	}
}
