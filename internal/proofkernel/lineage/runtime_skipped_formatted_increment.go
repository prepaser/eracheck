package lineage

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func runtimeSkippedFormattedIncrementPreserves(w RuntimeStatementPreservationWitness, fact, left, right, operator string) bool {
	if operator != "=" || !w.profileBound || w.Authority == nil || !w.Authority.Valid() || w.functionIdentity == "" ||
		w.Authority.Profile() != w.Profile || w.Authority.PolicyRevision() != w.NamePolicy.Revision() || !w.Authority.SyntaxMatches(w.SyntaxPolicy) ||
		w.FunctionShadowAuthority == nil || !engine.ProofFunctionShadowCompatible(CFGCertificate{Authority: w.Authority, NamePolicy: w.NamePolicy}, w.FunctionShadowAuthority) {
		return false
	}
	var destination string
	if !withSourceExpressionNamePolicy(left, w.NamePolicy, w.SyntaxPolicy, func(expr summaryExprRef) bool {
		if expr.node().kind != sourceIdentifier {
			return false
		}
		destination = expr.symbol()
		return true
	}) || w.NamePolicy.Equal(NameVariables, destination, fact) ||
		!simpleNestedDeclaration(destination, w.Declarations, w.NamePolicy, w.SyntaxPolicy, false) ||
		!simpleNestedDeclaration(fact, w.Declarations, w.NamePolicy, w.SyntaxPolicy, false) ||
		!runtimeFactMatchesTargetWithPolicy(fact, fact, w.NamePolicy) {
		return false
	}
	guard, call, ok := strings.Cut(right, "&&")
	if !ok {
		guard, call, ok = strings.Cut(right, "||")
		if !ok || trimSyntaxSpace(guard, w.SyntaxPolicy) != "1" {
			return false
		}
	} else if trimSyntaxSpace(guard, w.SyntaxPolicy) != "0" {
		return false
	}
	method, args, ok := sourceFormattedIncrementCall(call, w.NamePolicy, w.SyntaxPolicy)
	if !ok || w.FunctionShadowAuthority.Shadows(method, w.NamePolicy) {
		return false
	}
	contract, ok := verifierContractForCall(method, VerifierMethodKind, w.Profile, len(args))
	if !ok || contract.Disposition != "modeled" || contract.Effect != "pure-or-read" || contract.Transfer != "none" || len(contract.MutationTargets) != 0 {
		return false
	}
	index := 0
	if method == "REGEXPMATCH" {
		index = 1
	}
	formatted := trimSyntaxSpace(args[index], w.SyntaxPolicy)
	if len(formatted) < 5 || !strings.HasPrefix(formatted, `@"{`) || !strings.HasSuffix(formatted, `}"`) {
		return false
	}
	fragment := trimSyntaxSpace(formatted[3:len(formatted)-2], w.SyntaxPolicy)
	if !withSourceExpressionNamePolicy(fragment, w.NamePolicy, w.SyntaxPolicy, func(expr summaryExprRef) bool {
		if expr.node().kind != sourceUnary {
			return false
		}
		switch expr.symbol() {
		case "++", "++post", "--", "--post":
		default:
			return false
		}
		target := expr.child(expr.node().left)
		return target.valid() && target.node().kind == sourceIdentifier
	}) {
		return false
	}
	candidate := RuntimeFactWitness{Source: w.Source, Fact: fact, Target: fact, NamePolicy: w.NamePolicy, SyntaxPolicy: w.SyntaxPolicy,
		FunctionOwner: w.FunctionOwner, FunctionIdentity: w.functionIdentity, NestedIncrement: &RuntimeNestedIncrementWitness{Statement: w}}
	_, authenticated := nestedIncrementSourceAuthenticated(candidate, destination)
	return authenticated
}
