package engine

import (
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"

	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/gate"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func (c SummaryCallCapability) BranchReturn(actuals []value.Value) (value.Value, bool) {
	return c.BranchReturnWithRefs(actuals, nil)
}
func (c SummaryCallCapability) BranchReturnWithRefs(actuals []value.Value, refs map[int]map[string]value.Value) (value.Value, bool) {
	if !c.validRevision() {
		return Unknown(), false
	}
	return c.Capability.branchReturn.EvaluateWithRefs(actuals, refs)
}
func (c SummaryCallCapability) BranchReturnActuals(actuals []value.Value) ([]value.Value, bool) {
	if !c.validRevision() {
		return nil, false
	}
	return c.Capability.branchReturn.NormalizeActuals(actuals)
}
func (c SummaryCallCapability) BranchReturnRefIndex() int {
	if !c.validRevision() {
		return -1
	}
	return c.Capability.branchReturn.RefIndex()
}
func (c SummaryCallCapability) SelectedBranchRef(actuals []value.Value) (int, string, bool) {
	if !c.validRevision() {
		return -1, "", false
	}
	return c.Capability.branchReturn.SelectedRef(actuals)
}

func authenticateBranchReturn(function SummaryFunction) gate.BranchReturnGate {
	if !function.RequestBranchReturn || len(summaryFormalMutations(function)) != 0 || !branchReturnSignature(function) || !branchReturnHasCondition(function.CFG.Nodes, function.SyntaxPolicy) {
		return gate.BranchReturnGate{}
	}
	parameters := summaryFunctionParameterTargets(function)
	if len(parameters) != len(function.Parameters) || len(function.ParameterDefaults) != len(parameters) || len(function.ParameterOptional) != len(parameters) {
		return gate.BranchReturnGate{}
	}
	defaults, optional := summarySourceParameterContracts(function)
	headerDefaults, _ := summarySignatureParameterContractsFromHeader(function.Header)
	if len(defaults) != len(parameters) || len(optional) != len(parameters) || len(headerDefaults) != len(parameters) || !sameStringParameters(defaults, function.ParameterDefaults) || !sameBoolParameters(optional, function.ParameterOptional) {
		return gate.BranchReturnGate{}
	}
	input := gate.BranchSource{Name: summaryFunctionDefinitionKey(function), NamePolicy: function.NamePolicy, SyntaxPolicy: function.SyntaxPolicy, Profile: function.Profile, Evidence: parameterizedGateEvidence(function), Parameters: parameters, RefParameters: function.RefParameters, RefDimensions: summaryReferenceDimensions(function), Defaults: make([]value.Value, len(parameters)), DefaultKnown: make([]bool, len(parameters))}
	if input.Name == "" {
		return gate.BranchReturnGate{}
	}
	for index, source := range headerDefaults {
		if source == "" || !optional[index] || index < len(input.RefParameters) && input.RefParameters[index] {
			continue
		}
		var result value.Value
		valid := withSourceExpressionNamePolicy(strings.TrimSpace(source), function.NamePolicy, function.SyntaxPolicy, func(expression summaryExprRef) bool {
			var ok bool
			result, ok = evalCompactSourceConstant(expression)
			return ok && result.Constant() && result.Kind == value.IntegerValue
		})
		if valid {
			input.Defaults[index], input.DefaultKnown[index] = result, true
		}
	}
	for _, node := range function.CFG.Nodes {
		command, operand := sourceCommandWithPolicy(strings.TrimSpace(node.Source), function.SyntaxPolicy)
		input.Nodes = append(input.Nodes, gate.BranchSourceNode{Source: node.Source, Command: command, Operand: operand})
	}
	revision := SummaryFunctionRevision(function)
	authorization, ok := summaryauth.IssueGateAuthorization(input.AuthorizationInput(revision.Identity, revision.SHA256))
	if !ok {
		return gate.BranchReturnGate{}
	}
	return gate.CompileBranchReturn(input, authorization, revision.Identity, revision.SHA256)
}

func branchReturnHasCondition(nodes []graph.Node, syntaxes ...policy.SyntaxPolicy) bool {
	syntax := defaultSyntaxPolicy()
	if len(syntaxes) > 0 {
		syntax = syntaxes[0]
	}
	for _, node := range nodes {
		command, _ := sourceCommandWithPolicy(strings.TrimSpace(node.Source), syntax)
		if command == "IF" || command == "ELSEIF" {
			return true
		}
	}
	return false
}

func branchReturnSignature(function SummaryFunction) bool {
	command, rest := sourceCommandWithPolicy(strings.TrimSpace(function.ReturnDirective), function.SyntaxPolicy)
	if command != "#FUNCTION" || rest != "" || function.StringReturn || len(function.Parameters) == 0 ||
		len(function.RefParameters) != len(function.Parameters) || !verifySummarySignature(function) || !validSummaryRefDeclarations(function) {
		return false
	}
	kinds := summaryParameterKinds(function)
	dimensions := summaryReferenceDimensions(function)
	refs := 0
	for index := range function.Parameters {
		if index >= len(function.RefParameters) || index >= len(kinds) || kinds[index] != value.IntegerValue {
			return false
		}
		if !function.RefParameters[index] {
			continue
		}
		refs++
		if refs > 1 || index >= len(dimensions) || len(dimensions[index]) == 0 || len(dimensions[index]) > 2 {
			return false
		}
	}
	return true
}
