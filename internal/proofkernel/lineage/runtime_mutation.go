package lineage

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
)

// RuntimeMutationKind is the source-level form of a mutable runtime effect.
// It deliberately does not mirror semantic statuses: callers must submit a
// source claim and let this package derive its own status.
type RuntimeMutationKind uint8

const (
	RuntimeMutationDirectAssignment RuntimeMutationKind = iota + 1
	RuntimeMutationNamedSetVar
	RuntimeMutationNamedVarSetEx
)

type RuntimeMutationStatus uint8

const (
	RuntimeMutationUnknown RuntimeMutationStatus = iota
	RuntimeMutationCertified
	RuntimeMutationRejected
)

type RuntimeMutationVerification struct {
	Status          RuntimeMutationStatus
	TargetString    bool
	TargetTypeKnown bool
	TargetCertified bool
}

// RuntimeMutationClaim names a target already resolved by the semantic
// stage. Source is the expanded statement or expression that caused it.
type RuntimeMutationClaim struct {
	Source     string
	Target     string
	Kind       RuntimeMutationKind
	NamePolicy NamePolicy
}

// MutationDeclaration is source evidence, not a semantic declaration. Every
// visible declaration with the claimed name must be passed to the verifier.
type MutationDeclaration struct {
	Name   string
	Source string
}

// VerifyRuntimeMutation independently parses a direct assignment or named
// setter, checks the generated builtin contract, and authenticates its unique
// writable declaration. It does not use analyzer ASTs or contracts.
func VerifyRuntimeMutation(claim RuntimeMutationClaim, declarations []MutationDeclaration) RuntimeMutationStatus {
	return VerifyRuntimeMutationDetail(claim, declarations).Status
}

func VerifyRuntimeMutationDetail(claim RuntimeMutationClaim, declarations []MutationDeclaration) RuntimeMutationVerification {
	target := runtimeMutationCanonicalClaimTargetWithPolicy(claim.Target, claim.NamePolicy)
	if target == "" {
		return RuntimeMutationVerification{}
	}
	verification, sourceOK := runtimeMutationSourceVerification(claim, declarations, target, claim.NamePolicy)
	if !sourceOK {
		return verification
	}
	return runtimeMutationFinishVerification(claim, declarations, target, verification, claim.NamePolicy)
}

func runtimeMutationSourceVerification(
	claim RuntimeMutationClaim,
	declarations []MutationDeclaration,
	target string,
	policy NamePolicy,
) (RuntimeMutationVerification, bool) {
	switch claim.Kind {
	case RuntimeMutationDirectAssignment:
		left, _, operator, ok := summarySourceAssignmentParts(claim.Source)
		if !ok || !runtimeMutationTargetMatchesWithPolicy(left, target, policy) ||
			!runtimeMutationOperatorMatchesWithPolicy(operator, declarations, target, policy) {
			return RuntimeMutationVerification{}, false
		}
		return RuntimeMutationVerification{}, true
	case RuntimeMutationNamedSetVar, RuntimeMutationNamedVarSetEx:
		return runtimeMutationNamedSourceVerification(claim, declarations, target, policy)
	default:
		return RuntimeMutationVerification{}, false
	}
}

func runtimeMutationNamedSourceVerification(
	claim RuntimeMutationClaim,
	declarations []MutationDeclaration,
	target string,
	policy NamePolicy,
) (RuntimeMutationVerification, bool) {
	name, arguments, ok := runtimeMutationCall(claim.Source)
	if !ok || name != runtimeMutationCommand(claim.Kind) || !runtimeMutationContractMatches(name, arguments) {
		return RuntimeMutationVerification{}, false
	}
	literal, ok := runtimeMutationLiteralTargetWithPolicy(arguments[0], policy)
	if !ok || literal != target {
		return RuntimeMutationVerification{}, false
	}
	stringTarget, typeKnown := runtimeMutationDeclarationStringWithPolicy(target, declarations, policy)
	status := runtimeMutationDeclarationStatusWithPolicy(target, declarations, policy)
	_, exactTarget := runtimeExactMutationTargetWithPolicy(target, declarations, policy)
	verification := RuntimeMutationVerification{
		TargetString: stringTarget, TargetTypeKnown: typeKnown,
		TargetCertified: status == RuntimeMutationCertified && exactTarget,
	}
	return verification, runtimeMutationValueMatchesWithPolicy(arguments, claim.Kind, declarations, target, policy)
}

func runtimeMutationFinishVerification(
	claim RuntimeMutationClaim,
	declarations []MutationDeclaration,
	target string,
	verification RuntimeMutationVerification,
	policy NamePolicy,
) RuntimeMutationVerification {
	stringTarget, typeKnown := runtimeMutationDeclarationStringWithPolicy(target, declarations, policy)
	status := runtimeMutationDeclarationStatusWithPolicy(target, declarations, policy)
	if status == RuntimeMutationUnknown && claim.Kind == RuntimeMutationDirectAssignment &&
		runtimeMutationImplicitLocalWithPolicy(target, policy) && !runtimeMutationHasDeclarationWithPolicy(target, declarations, policy) {
		status = RuntimeMutationCertified
	}
	verification.Status, verification.TargetString, verification.TargetTypeKnown = status, stringTarget, typeKnown
	if claim.Kind == RuntimeMutationDirectAssignment {
		verification.TargetCertified = status == RuntimeMutationCertified
	}
	return verification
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
	stringTarget, known := runtimeMutationDeclarationStringWithPolicy(target, declarations, policy)
	if !known {
		return runtimeMutationImplicitLocalWithPolicy(target, policy)
	}
	if operator == "++" || operator == "--" {
		return !stringTarget
	}
	if stringTarget {
		return operator == "=" || operator == "'="
	}
	return operator != "'="
}

func runtimeMutationCommand(kind RuntimeMutationKind) string {
	if kind == RuntimeMutationNamedVarSetEx {
		return "VARSETEX"
	}
	return "SETVAR"
}

func runtimeMutationTargetMatchesWithPolicy(source, target string, policy NamePolicy) bool {
	actual, ok := runtimeMutationCanonicalTargetWithPolicy(source, policy)
	return ok && actual == target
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
	open := strings.IndexByte(source, '(')
	if open <= 0 || !strings.HasSuffix(strings.TrimSpace(source), ")") {
		return "", nil, false
	}
	name := key(strings.TrimSpace(source[:open]))
	if name == "" {
		return "", nil, false
	}
	close, ok := runtimeMutationClosingParen(source, open)
	if !ok || strings.TrimSpace(source[close+1:]) != "" {
		return "", nil, false
	}
	arguments, ok := runtimeMutationArguments(source[open+1 : close])
	return name, arguments, ok
}

func runtimeMutationClosingParen(source string, open int) (int, bool) {
	depth := 0
	var quote runtimeMutationQuoteState
	for index := open; index < len(source); index++ {
		character := source[index]
		if quote.consume(character) {
			continue
		}
		switch character {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return index, true
			}
			if depth < 0 {
				return 0, false
			}
		}
	}
	return 0, false
}

func runtimeMutationArguments(source string) ([]string, bool) {
	if strings.TrimSpace(source) == "" {
		return nil, true
	}
	var out []string
	start, depth := 0, 0
	var quote runtimeMutationQuoteState
	for index := 0; index < len(source); index++ {
		character := source[index]
		if quote.consume(character) {
			continue
		}
		split, valid := runtimeMutationArgumentDelimiter(character, &depth)
		if !valid {
			return nil, false
		}
		if split {
			argument := strings.TrimSpace(source[start:index])
			if argument == "" {
				return nil, false
			}
			out, start = append(out, argument), index+1
		}
	}
	if quote.quoted || depth != 0 {
		return nil, false
	}
	last := strings.TrimSpace(source[start:])
	if last == "" {
		return nil, false
	}
	return append(out, last), true
}

type runtimeMutationQuoteState struct {
	quoted  bool
	escaped bool
}

func (state *runtimeMutationQuoteState) consume(character byte) bool {
	if !state.quoted {
		if character != '"' {
			return false
		}
		state.quoted = true
		return true
	}
	if state.escaped {
		state.escaped = false
		return true
	}
	switch character {
	case '\\':
		state.escaped = true
	case '"':
		state.quoted = false
	}
	return true
}

func runtimeMutationArgumentDelimiter(character byte, depth *int) (split, valid bool) {
	switch character {
	case '(', '[', '{':
		*depth++
	case ')', ']', '}':
		if *depth == 0 {
			return false, false
		}
		*depth--
	case ',':
		return *depth == 0, true
	}
	return false, true
}

func runtimeMutationContractMatches(name string, arguments []string) bool {
	contract, ok := verifierCommandContractAnyRuntime(name, len(arguments))
	return ok && contract.Disposition == "modeled" && contract.Transfer == "variable-write"
}

func runtimeMutationLiteralTargetWithPolicy(source string, policy NamePolicy) (string, bool) {
	return runtimeMutationLiteralTargetWithPolicyAndSyntax(source, policy, defaultSyntaxPolicy())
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

func runtimeMutationCanonicalClaimTargetWithPolicy(target string, policy NamePolicy) string {
	return runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(target, policy, defaultSyntaxPolicy())
}

func runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(target string, policy NamePolicy, syntax SyntaxPolicy) string {
	target, ok := runtimeMutationCanonicalTargetWithPolicyAndSyntax(target, policy, syntax)
	if !ok {
		return ""
	}
	return target
}

func runtimeMutationValueMatchesWithPolicy(arguments []string, kind RuntimeMutationKind, declarations []MutationDeclaration, target string, policy NamePolicy) bool {
	if len(arguments) < 2 {
		return false
	}
	stringTarget, known := runtimeMutationDeclarationStringWithPolicy(target, declarations, policy)
	if !known {
		return false
	}
	valueString := false
	parsed := withSourceExpression(arguments[1], func(expression summaryExprRef) bool {
		valueString = expression.node().kind == sourceString
		return expression.node().kind == sourceString || expression.node().kind == sourceInteger
	})
	return parsed && valueString == stringTarget
}

func runtimeMutationDeclarationStatusWithPolicy(target string, declarations []MutationDeclaration, policy NamePolicy) RuntimeMutationStatus {
	match, found := runtimeMutationDeclarationWithPolicy(target, declarations, policy)
	if !found {
		if runtimeMutationHasDeclarationWithPolicy(target, declarations, policy) {
			return RuntimeMutationUnknown
		}
		return runtimeMutationSystemStatusWithPolicy(target, policy)
	}
	if match.constant {
		return RuntimeMutationRejected
	}
	return RuntimeMutationCertified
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

func runtimeMutationImplicitLocalWithPolicy(target string, policy NamePolicy) bool {
	rawName, indexes := runtimeMutationTargetShape(target)
	name, ok := policy.Normalize(NameVariables, rawName)
	if !ok {
		return false
	}
	if name == "" || indexes != 0 {
		return false
	}
	_, system := summarySystemVariable(name)
	return !system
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
