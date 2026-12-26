package application

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	source "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// TypedRejectedNestedCall certifies a rejected assignment before its nested call executes.
func TypedRejectedNestedCall(w CallSiteWitness) bool {
	if w.Authority == nil || !w.Authority.Valid() || w.Authority.Profile() != w.Profile || w.Authority.PolicyRevision() != w.NamePolicy.Revision() || !w.Authority.SyntaxMatches(w.SyntaxPolicy) || w.StatementID == 0 || w.Optional || w.Tail {
		return false
	}
	owner, ok := callSiteFunctionOwner(w.FunctionIdentity, w.NamePolicy)
	if !ok {
		return false
	}
	caller, ok := rawFormattedCaller(w.Authority, owner, w.FunctionIdentity)
	if !ok || caller.statements[w.StatementID] != strings.TrimSpace(w.Statement) {
		return false
	}
	header, ok := engine.CurrentCalleeHeader(w.Authority, w.Target)
	if !ok || header.ReturnDirective != "#FUNCTION" && header.ReturnDirective != "#FUNCTIONS" {
		return false
	}
	left, right, operator, ok := syntax.StatementAssignmentParts(w.Statement, w.SyntaxPolicy)
	if !ok || operator != "=" {
		return false
	}
	var dest string
	if !callSiteWithExpression(left, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, func(e syntax.Ref) bool {
		if e.Kind() != syntax.Identifier {
			return false
		}
		dest, ok = w.NamePolicy.Normalize(policy.NameVariables, e.Symbol())
		return ok && dest != ""
	}) {
		return false
	}
	catalog := w.Authority.Catalog()
	if catalog == nil || len(catalog.SourceDeclarations(source.DeclarationGlobal, "", dest)) != 0 {
		return false
	}
	declarations := catalog.SourceDeclarations(source.DeclarationArray, owner, dest)
	if len(declarations) != 1 || declarations[0].Ambiguous || declarations[0].StringType || declarations[0].CharacterData {
		return false
	}
	shadow, ok := catalog.IssueFunctionShadowAuthority()
	if !ok || !shadow.ValidFor(w.NamePolicy) {
		return false
	}
	rejected := false
	parsed := callSiteWithExpression(right, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, func(e syntax.Ref) bool {
		var visit func(syntax.Ref)
		visit = func(current syntax.Ref) {
			if !current.Valid() || rejected {
				return
			}
			node := current.Node()
			if current.Kind() == syntax.Call && node.Count == 1 {
				wrapper, known := w.NamePolicy.Normalize(policy.NameFunctions, current.Symbol())
				nested := current.Arg(0)
				if known && !shadow.Shadows(wrapper, w.NamePolicy) && nested.Kind() == syntax.Call &&
					int(nested.Node().Count) == len(w.Actuals) && w.NamePolicy.Equal(policy.NameFunctions, nested.Symbol(), w.Target) {
					argument, other := "integer", "string"
					if header.ReturnDirective == "#FUNCTIONS" {
						argument, other = other, argument
					}
					variants := contracts.ApplicableVerifierContracts(wrapper, contracts.VerifierMethodKind, w.Profile, 1, []string{argument})
					if len(variants) != 0 {
						rejected = current.ID() == e.ID() && contracts.MethodReturnTypes[wrapper] == contracts.StateResultString
					} else {
						rejected = len(contracts.ApplicableVerifierContracts(wrapper, contracts.VerifierMethodKind, w.Profile, 1, []string{other})) != 0
					}
				}
			}
			switch current.Kind() {
			case syntax.Unary:
				visit(current.Child(node.Left))
			case syntax.Binary:
				visit(current.Child(node.Left))
				visit(current.Child(node.Right))
			case syntax.Conditional:
				visit(current.Child(node.Left))
				visit(current.Child(node.Right))
				visit(current.Child(node.Third))
			case syntax.Call, syntax.Array:
				for i := range int(node.Count) {
					visit(current.Arg(i))
				}
			}
		}
		visit(e)
		return true
	})
	return parsed && rejected && w.Authority.Valid()
}
