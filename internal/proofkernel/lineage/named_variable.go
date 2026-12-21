package lineage

import (
	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
	"strings"
)

type NamedVariableReadClaim struct {
	Source       string
	Target       string
	Declarations []MutationDeclaration
	NamePolicy   NamePolicy
	SyntaxPolicy SyntaxPolicy
}

type NamedVariableReadVerification struct {
	Certified bool
	String    bool
}

func VerifyNamedVariableRead(claim NamedVariableReadClaim) NamedVariableReadVerification {
	target := runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(claim.Target, claim.NamePolicy, claim.SyntaxPolicy)
	if target == "" {
		return NamedVariableReadVerification{}
	}
	name, arguments, ok := namedVariableReadCall(claim.Source, claim.NamePolicy, claim.SyntaxPolicy)
	if !ok || len(arguments) != 1 {
		return NamedVariableReadVerification{}
	}
	contract, ok := verifierMethodContractAnyRuntime(name, len(arguments))
	if !ok || contract.Disposition != "modeled" ||
		contract.NamedVariable != "read-int" && contract.NamedVariable != "read-string" {
		return NamedVariableReadVerification{}
	}
	literal, ok := runtimeMutationLiteralTargetWithPolicyAndSyntax(arguments[0], claim.NamePolicy, claim.SyntaxPolicy)
	if !ok || literal != target {
		return NamedVariableReadVerification{}
	}
	stringTarget, known := runtimeNamedVariableReadString(target, claim.Declarations, claim.NamePolicy)
	if !known || stringTarget != (contract.NamedVariable == "read-string") {
		return NamedVariableReadVerification{}
	}
	return NamedVariableReadVerification{Certified: true, String: stringTarget}
}

func namedVariableReadCall(source string, policy NamePolicy, syntax SyntaxPolicy) (string, []string, bool) {
	source = strings.TrimSpace(source)
	if _, right, _, assignment := summarySourceAssignmentParts(source); assignment {
		source = strings.TrimSpace(right)
	}
	if !withSourceExpressionNamePolicy(source, policy, syntax, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceCall {
			return false
		}
		return policy.Equal(NameFunctions, expression.symbol(), "GETVAR") || policy.Equal(NameFunctions, expression.symbol(), "GETVARS")
	}) {
		return "", nil, false
	}
	return mutation.Call(source)
}

func CanonicalNamedVariableTarget(target string, policy NamePolicy) (string, bool) {
	return CanonicalNamedVariableTargetWithSyntax(target, policy, SyntaxPolicy{})
}

func CanonicalNamedVariableTargetWithSyntax(target string, policy NamePolicy, syntax SyntaxPolicy) (string, bool) {
	return runtimeMutationCanonicalTargetWithPolicyAndSyntax(target, policy, syntax)
}
