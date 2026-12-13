package engine

import (
	"crypto/sha256"
	"encoding/hex"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"strings"

	gate "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func parameterizedGateSignature(function SummaryFunction) (string, int, bool) {
	command, rest := sourceCommandWithPolicy(strings.TrimSpace(function.ReturnDirective), function.SyntaxPolicy)
	if command != "#FUNCTION" || rest != "" || function.StringReturn || len(function.Parameters) != 1 ||
		len(function.RefParameters) != 1 || function.RefParameters[0] || !verifySummarySignature(function) {
		return "", 0, false
	}
	name, parameters, ok := summarySignatureHeader(strings.TrimSpace(function.Header))
	if !ok || !function.NamePolicy.Equal(policy2.NameFunctions, name, function.Name) {
		return "", 0, false
	}
	parts := pksyntax.SplitSourceTopLevel(parameters, ',')
	if len(parts) != 1 {
		return "", 0, false
	}
	formal, defaultSource, found := strings.Cut(parts[0], "=")
	arg, argOK := function.NamePolicy.Normalize(policy2.NameVariables, "ARG")
	formalName := summarySignatureParameter(formal, function.NamePolicy)
	parameterName, parameterOK := function.NamePolicy.Normalize(policy2.NameVariables, function.Parameters[0])
	if !found || !argOK || !parameterOK || formalName != arg || parameterName != arg {
		return "", 0, false
	}
	value, ok := directNonzeroIntegerWithPolicies(defaultSource, function.NamePolicy, function.SyntaxPolicy)
	if !ok {
		return "", 0, false
	}
	return parameterName, value, true
}

func directNonzeroIntegerWithPolicies(source string, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy) (int, bool) {
	value, ok := 0, false
	parsed := withSourceExpressionNamePolicy(source, policy, syntax, func(expression summaryExprRef) bool {
		node := expression.node()
		value, ok = node.value, node.kind == sourceInteger && node.value != 0
		return ok
	})
	return value, parsed && ok
}

func parameterizedGateBodyWithPolicies(nodes []graph.Node, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy) (string, bool) {
	returnSource, found := "", false
	for _, raw := range nodes {
		if strings.TrimSpace(raw.Source) == "" {
			continue
		}
		node := graph.AuthenticateNodeWithSyntax(raw, policy, syntax)
		if node.Name != "" {
			return "", false
		}
		if node.Command == "RETURNF" {
			if found || strings.TrimSpace(node.Operand()) == "" {
				return "", false
			}
			returnSource, found = node.Operand(), true
			continue
		}
		if node.Command != "" && !literalReturnDeclaration(node.Command) {
			return "", false
		}
	}
	return returnSource, found
}

func parameterizedGateEvidence(function SummaryFunction) gate.ParameterizedGateEvidence {
	target, ok := summaryFunctionDefinitionName(function)
	if !ok {
		return gate.ParameterizedGateEvidence{}
	}
	return gate.ParameterizedGateEvidence{
		Target: target, DefinitionIdentity: firstNonEmpty(function.DefinitionIdentity, target),
		DefinitionSHA256: summaryFunctionSHA256(function),
	}
}

func summaryFunctionSHA256(function SummaryFunction) string {
	digest := sha256.New()
	for _, source := range append([]string{function.Header, function.ReturnDirective}, function.Declarations...) {
		_, _ = digest.Write([]byte(source))
		_, _ = digest.Write([]byte{0})
	}
	for _, node := range function.CFG.Nodes {
		_, _ = digest.Write([]byte(node.Source))
		_, _ = digest.Write([]byte{0})
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
