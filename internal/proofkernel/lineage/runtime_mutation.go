package lineage

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
)

type RuntimeMutationKind = mutation.RuntimeMutationKind

const (
	RuntimeMutationDirectAssignment = mutation.RuntimeMutationDirectAssignment
	RuntimeMutationNamedSetVar      = mutation.RuntimeMutationNamedSetVar
	RuntimeMutationNamedVarSetEx    = mutation.RuntimeMutationNamedVarSetEx
)

type RuntimeMutationStatus = mutation.RuntimeMutationStatus

const (
	RuntimeMutationUnknown   = mutation.RuntimeMutationUnknown
	RuntimeMutationCertified = mutation.RuntimeMutationCertified
	RuntimeMutationRejected  = mutation.RuntimeMutationRejected
)

type RuntimeMutationVerification = mutation.RuntimeMutationVerification
type RuntimeMutationClaim = mutation.RuntimeMutationClaim
type MutationDeclaration = mutation.MutationDeclaration

func VerifyRuntimeMutation(claim RuntimeMutationClaim, declarations []MutationDeclaration) RuntimeMutationStatus {
	return mutation.VerifyRuntimeMutation(claim, declarations)
}

func VerifyRuntimeMutationDetail(claim RuntimeMutationClaim, declarations []MutationDeclaration) RuntimeMutationVerification {
	return mutation.VerifyRuntimeMutationDetail(claim, declarations)
}

func runtimeMutationHasDeclaration(target string, declarations []MutationDeclaration) bool {
	return runtimeMutationHasDeclarationWithPolicy(target, declarations, NamePolicy{})
}

func runtimeMutationHasDeclarationWithPolicy(target string, declarations []MutationDeclaration, policy NamePolicy) bool {
	rawName, _ := runtimeMutationTargetShape(target)
	name, ok := policy.Normalize(NameVariables, rawName)
	if !ok {
		return false
	}
	for _, declaration := range declarations {
		declarationName, declarationOK := policy.Normalize(NameVariables, declaration.Name)
		if declarationOK && declarationName == name && !runtimeMutationLocalSizeDeclaration(name, declaration.Source) {
			return true
		}
	}
	return false
}

func runtimeMutationOperatorMatches(operator string, declarations []MutationDeclaration, target string) bool {
	return runtimeMutationOperatorMatchesWithPolicy(operator, declarations, target, NamePolicy{})
}

func runtimeMutationOperatorMatchesWithPolicy(operator string, declarations []MutationDeclaration, target string, policy NamePolicy) bool {
	return mutation.OperatorMatchesWithPolicy(operator, declarations, target, policy)
}

func runtimeMutationCommand(kind RuntimeMutationKind) string {
	if kind == RuntimeMutationNamedVarSetEx {
		return "VARSETEX"
	}
	return "SETVAR"
}

func runtimeMutationCall(source string) (string, []string, bool) {
	source = strings.TrimSpace(source)
	if _, right, _, assignment := summarySourceAssignmentParts(source); assignment {
		source = right
	}
	if name, arguments, ok := runtimeMutationCallExpression(source); ok {
		return name, arguments, true
	}
	name, arguments := sourceCommand(source)
	if name == "" || strings.TrimSpace(arguments) == "" {
		return "", nil, false
	}
	values, ok := runtimeMutationArguments(arguments)
	return name, values, ok
}

func runtimeMutationCallExpression(source string) (string, []string, bool) {
	return mutation.CallExpression(source)
}

func runtimeMutationClosingParen(source string, open int) (int, bool) {
	return mutation.ClosingParen(source, open)
}

func runtimeMutationArguments(source string) ([]string, bool) {
	return mutation.Arguments(source)
}

func runtimeMutationLiteralTargetWithPolicyAndSyntax(source string, policy NamePolicy, syntax SyntaxPolicy) (string, bool) {
	value := ""
	ok := withSourceExpressionNamePolicy(source, policy, syntax, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceString {
			return false
		}
		value = expression.symbol()
		return true
	})
	if !ok || value == "" {
		return "", false
	}
	return runtimeMutationCanonicalTargetWithPolicyAndSyntax(value, policy, syntax)
}

func runtimeMutationCanonicalTargetWithPolicy(source string, policy NamePolicy) (string, bool) {
	return runtimeMutationCanonicalTargetWithPolicyAndSyntax(source, policy, defaultSyntaxPolicy())
}

func runtimeMutationCanonicalTargetWithPolicyAndSyntax(source string, policy NamePolicy, syntax SyntaxPolicy) (string, bool) {
	return mutation.CanonicalTargetWithSyntax(source, policy, syntax)
}

func runtimeMutationExactInteger(expression summaryExprRef) (int, bool) {
	return mutation.ExactInteger(expression.ref)
}

func runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(target string, policy NamePolicy, syntax SyntaxPolicy) string {
	target, ok := runtimeMutationCanonicalTargetWithPolicyAndSyntax(target, policy, syntax)
	if !ok {
		return ""
	}
	return target
}

func runtimeMutationDeclarationString(target string, declarations []MutationDeclaration) (bool, bool) {
	return runtimeMutationDeclarationStringWithPolicy(target, declarations, NamePolicy{})
}

func runtimeMutationDeclarationStringWithPolicy(target string, declarations []MutationDeclaration, policy NamePolicy) (bool, bool) {
	match, found := runtimeMutationDeclarationWithPolicy(target, declarations, policy)
	if !found {
		if runtimeMutationHasDeclarationWithPolicy(target, declarations, policy) {
			return false, false
		}
		contract, ok := runtimeMutationSystemContractWithPolicy(target, policy)
		return contract.stringValue, ok
	}
	return match.stringValue, found
}

type runtimeMutationDeclarationInfo struct {
	constant, stringValue bool
	rank                  int
}

func runtimeMutationDeclarationWithPolicy(target string, declarations []MutationDeclaration, policy NamePolicy) (runtimeMutationDeclarationInfo, bool) {
	rawTargetName, indexes := runtimeMutationTargetShape(target)
	targetName, targetOK := policy.Normalize(NameVariables, rawTargetName)
	if !targetOK || targetName == "" {
		return runtimeMutationDeclarationInfo{}, false
	}
	var result runtimeMutationDeclarationInfo
	found := false
	for _, declaration := range declarations {
		declarationName, declarationOK := policy.Normalize(NameVariables, declaration.Name)
		if !declarationOK || declarationName != targetName {
			continue
		}
		if runtimeMutationLocalSizeDeclaration(targetName, declaration.Source) {
			continue
		}
		info, declarationName, ok := runtimeMutationParseDeclaration(declaration.Source)
		declarationName, declarationOK = policy.Normalize(NameVariables, declarationName)
		if !ok || !declarationOK || declarationName != targetName ||
			indexes > 0 && indexes != info.rank {
			return runtimeMutationDeclarationInfo{}, false
		}
		if found {
			return runtimeMutationDeclarationInfo{}, false
		}
		result, found = info, true
	}
	return result, found
}

func runtimeMutationLocalSizeDeclaration(name, declaration string) bool {
	command, _ := sourceCommand(trimSyntaxSpace(declaration, defaultSyntaxPolicy()))
	return name == "LOCAL" && command == "#LOCALSIZE" || name == "LOCALS" && command == "#LOCALSSIZE"
}

func runtimeExactMutationTarget(target string, declarations []MutationDeclaration) (runtimeMutationDeclarationInfo, bool) {
	return runtimeExactMutationTargetWithPolicy(target, declarations, NamePolicy{})
}

func runtimeExactMutationTargetWithPolicy(target string, declarations []MutationDeclaration, policy NamePolicy) (runtimeMutationDeclarationInfo, bool) {
	info, found := runtimeMutationDeclarationWithPolicy(target, declarations, policy)
	_, indexes := runtimeMutationTargetShape(target)
	if found {
		return info, indexes == info.rank
	}
	if runtimeMutationHasDeclarationWithPolicy(target, declarations, policy) {
		return runtimeMutationDeclarationInfo{}, false
	}
	contract, known := runtimeMutationSystemContractWithPolicy(target, policy)
	if !known || !runtimeSystemTargetRank(contract, indexes) {
		return runtimeMutationDeclarationInfo{}, false
	}
	return runtimeMutationDeclarationInfo{
		constant: !contract.writable, stringValue: contract.stringValue, rank: indexes,
	}, true
}

func runtimeMutationParseDeclaration(source string) (runtimeMutationDeclarationInfo, string, bool) {
	command, rest := sourceCommand(trimSyntaxSpace(source, defaultSyntaxPolicy()))
	if command != "#DIM" && command != "#DIMS" {
		return runtimeMutationDeclarationInfo{}, "", false
	}
	before, _, _ := strings.Cut(rest, ",")
	before, _, _ = strings.Cut(before, "=")
	fields := sourceSyntaxFields(before)
	if len(fields) == 0 {
		return runtimeMutationDeclarationInfo{}, "", false
	}
	parts, partsOK := runtimeMutationArguments(rest)
	if !partsOK || len(parts) == 0 {
		return runtimeMutationDeclarationInfo{}, "", false
	}
	info := runtimeMutationDeclarationInfo{stringValue: command == "#DIMS", rank: len(parts) - 1}
	for _, field := range fields[:len(fields)-1] {
		if key(field) == "REF" {
			return runtimeMutationDeclarationInfo{}, "", false
		}
		if key(field) == "CONST" {
			info.constant = true
		}
	}
	name := trimSyntaxSpace(fields[len(fields)-1], defaultSyntaxPolicy())
	if name == "" {
		return runtimeMutationDeclarationInfo{}, "", false
	}
	return info, name, true
}

func runtimeMutationSystemStatus(target string) RuntimeMutationStatus {
	return runtimeMutationSystemStatusWithPolicy(target, NamePolicy{})
}

func runtimeMutationSystemStatusWithPolicy(target string, policy NamePolicy) RuntimeMutationStatus {
	contract, known := runtimeMutationSystemContractWithPolicy(target, policy)
	if !known {
		return RuntimeMutationUnknown
	}
	if !contract.writable {
		return RuntimeMutationRejected
	}
	return RuntimeMutationCertified
}

func runtimeMutationSystemContractWithPolicy(target string, policy NamePolicy) (systemVariableContract, bool) {
	rawName, indexes := runtimeMutationTargetShape(target)
	name, ok := policy.Normalize(NameVariables, rawName)
	if !ok {
		return systemVariableContract{}, false
	}
	contract, known := summarySystemVariable(name)
	return contract, known && (indexes == 0 || runtimeSystemTargetRank(contract, indexes))
}

func runtimeSystemTargetRank(contract systemVariableContract, indexes int) bool {
	return indexes == int(contract.rank) || contract.storage == systemVariableCharacter && indexes == int(contract.rank)+1
}

func runtimeMutationTargetShape(target string) (string, int) {
	name, suffix, found := strings.Cut(target, ":")
	if name == "" {
		return "", 0
	}
	if !found {
		return name, 0
	}
	return name, strings.Count(suffix, ":") + 1
}
