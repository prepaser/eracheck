package application

import (
	"strings"

	cfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func ConditionalFormattedArguments(w CallSiteWitness) bool {
	return w.Authority != nil && w.Authority.Valid() && rawFormattedNumericCallee(w.Authority, w.Target) && rawFormattedArguments(w)
}

func ConditionalFormattedAssignment(w CallSiteWitness) (string, bool) {
	if w.Authority == nil || !w.Authority.Valid() || w.Authority.Profile() != w.Profile ||
		w.Authority.PolicyRevision() != w.NamePolicy.Revision() || !w.Authority.SyntaxMatches(w.SyntaxPolicy) ||
		w.StatementID == 0 || w.Optional || w.Tail {
		return "", false
	}
	owner, ok := callSiteFunctionOwner(w.FunctionIdentity, w.NamePolicy)
	if !ok {
		return "", false
	}
	function, ok := rawFormattedCaller(w.Authority, owner, w.FunctionIdentity)
	if !ok || function.statements[w.StatementID] != strings.TrimSpace(w.Statement) {
		return "", false
	}
	left, body, operator, ok := syntax.StatementAssignmentParts(w.Statement, w.SyntaxPolicy)
	if !ok || operator != "=" {
		return "", false
	}
	var destination string
	if !callSiteWithExpression(left, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, func(expression syntax.Ref) bool {
		if expression.Kind() != syntax.Identifier {
			return false
		}
		destination = expression.Symbol()
		return true
	}) {
		return "", false
	}
	catalog := w.Authority.Catalog()
	if catalog == nil || len(catalog.SourceDeclarations(source.DeclarationGlobal, "", destination)) != 0 {
		return "", false
	}
	var declaration source.Declaration
	count := 0
	for _, candidate := range catalog.SourceDeclarations(source.DeclarationArray, owner, destination) {
		if candidate.File == function.header.File && candidate.OwnerID == function.header.ID {
			declaration = candidate
			count++
		}
	}
	if count != 1 || declaration.Ambiguous || !declaration.StringType || declaration.CharacterData {
		return "", false
	}
	command, operands := cfg.CommandWithPolicy(strings.TrimSpace(declaration.Source), w.SyntaxPolicy)
	if command != "#DIMS" || !w.NamePolicy.Equal(policy.NameVariables, strings.TrimSpace(operands), destination) ||
		!rawFormattedNumericCallee(w.Authority, w.Target) || !rawFormattedArguments(w) {
		return "", false
	}
	return body, w.Authority.Valid() && w.Authority.Catalog() == catalog && (catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent())
}
