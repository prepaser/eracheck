package engine

import (
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/gate"
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"
)

func authenticatePureFunction(function SummaryFunction, state summaryState, fields SummaryField) gate.PureFunctionToken {
	const required = SummaryCallSafetyFields
	if fields&required != required || !verifySummarySignature(function) || function.StringReturn || state.effects != summaryEffectEngine || state.unknown != 0 || state.writes != 0 || len(state.mutations) != 0 || !state.mayReturn || len(function.Parameters) != len(function.RefParameters) {
		return gate.PureFunctionToken{}
	}
	for _, ref := range function.RefParameters {
		if ref {
			return gate.PureFunctionToken{}
		}
	}
	name, ok := summaryFunctionDefinitionName(function)
	if !ok {
		return gate.PureFunctionToken{}
	}
	expression, ok := parameterizedGateBodyWithPolicies(function.CFG.Nodes, function.NamePolicy, function.SyntaxPolicy)
	if !ok {
		return gate.PureFunctionToken{}
	}
	input := gate.ParameterizedInput{Name: name, Expression: expression, Parameters: state.parameters, Profile: function.Profile, Policy: function.NamePolicy, Syntax: function.SyntaxPolicy, Evidence: parameterizedGateEvidence(function), Revision: SummaryFunctionRevision(function)}
	authorization, ok := summaryauth.IssueGateAuthorization(gate.ParameterizedAuthorizationInput(input))
	if !ok {
		return gate.PureFunctionToken{}
	}
	return gate.CompilePure(input, authorization)
}
func authenticateParameterizedReturn(context *summaryVerificationContext, function SummaryFunction, revision source.Revision) gate.ParameterizedReturnGate {
	parameter, _, ok := parameterizedGateSignature(function)
	if !ok || context == nil || len(summaryFormalMutations(function)) != 0 {
		return gate.ParameterizedReturnGate{}
	}
	expression, ok := parameterizedGateBodyWithPolicies(function.CFG.Nodes, function.NamePolicy, function.SyntaxPolicy)
	if !ok {
		return gate.ParameterizedReturnGate{}
	}
	name, ok := summaryFunctionDefinitionName(function)
	if !ok {
		return gate.ParameterizedReturnGate{}
	}
	input := gate.ParameterizedInput{Name: name, Expression: expression, Parameters: []string{parameter}, Profile: function.Profile, Policy: function.NamePolicy, Syntax: function.SyntaxPolicy, Evidence: parameterizedGateEvidence(function), Revision: revision}
	authorization, ok := summaryauth.IssueGateAuthorization(gate.ParameterizedAuthorizationInput(input))
	if !ok {
		return gate.ParameterizedReturnGate{}
	}
	compiling := map[string]bool{}
	return gate.CompileParameterized(input, authorization, func(name string) (gate.PureFunctionToken, bool) {
		if context.nameCounts[name] == 1 {
			if compiling[name] {
				return gate.PureFunctionToken{}, false
			}
			compiling[name] = true
			defer delete(compiling, name)
			helper, ok := context.functionByName[name]
			if !ok {
				return gate.PureFunctionToken{}, false
			}
			state := context.states[helper.Name]
			helper.RequestParameterizedGate = false
			token := authenticatePureFunction(helper, state, context.certifyFunction(helper).Fields)
			return token, token.Valid()
		}
		token, ok := context.externalPure[name]
		if !ok {
			return gate.PureFunctionToken{}, false
		}
		matches := 0
		for rawName, capability := range context.external {
			if context.functionKey(rawName) == name && capability != nil && capability.ValidForRevision(token.Revision()) &&
				capability.policyRevision == function.NamePolicy.Revision() && capability.syntaxRevision == function.SyntaxPolicy.Revision() && capability.Profile() == function.Profile && capability.Debug() == function.Debug {
				matches++
			}
		}
		return token, matches == 1
	})
}
