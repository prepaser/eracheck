package engine

import (
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/gate"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"testing"
)

func TestParameterizedGateRejectsForeignHelperToken(t *testing.T) {
	names := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	raw := []string{"@F(ARG=1)", "#FUNCTION", "RETURNF H(ARG)", "@H(ARG)", "#FUNCTION", "RETURNF ARG+1", "@h(ARG)", "#FUNCTION", "RETURNF ARG"}
	lines := make([]proofsource.Line, len(raw))
	for i, text := range raw {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarations(reader, names))
	defer context.Release()
	lower := parameterizedFunctionFromCatalogTest(t, context, "h", "RETURNF ARG")
	lower.ParameterDefaults, lower.RequestPureToken = []string{""}, true
	lowerResult := VerifySummaryClaims([]SummaryFunction{lower}, nil)["h"]
	upper := parameterizedFunctionFromCatalogTest(t, context, "H", "RETURNF ARG+1")
	upper.ParameterDefaults, upper.RequestPureToken = []string{""}, true
	upperResult := VerifySummaryClaims([]SummaryFunction{upper}, nil)["H"]
	owner := parameterizedFunctionFromCatalogTest(t, context, "F", "RETURNF H(ARG)")
	owner.ParameterDefaults = []string{"1"}
	owner.Calls = map[int][]SummaryCall{0: {{Target: "H"}}}
	if !lowerResult.PureFunction.Valid() || !upperResult.PureFunction.Valid() || upperResult.Capability == nil {
		t.Fatal("helper fixtures were not certified")
	}
	owner.PureHelpers = []gate.PureFunctionToken{lowerResult.PureFunction}
	result := VerifySummaryClaims([]SummaryFunction{owner}, map[string]*SummaryCapability{"H": upperResult.Capability})["F"]
	if result.ParameterizedReturn.Name() != "" {
		t.Fatal("accepted a different helper's token")
	}
}
