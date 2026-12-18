package mutation

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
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
	NamePolicy pkpolicy.NamePolicy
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
	policy pkpolicy.NamePolicy,
) (RuntimeMutationVerification, bool) {
	switch claim.Kind {
	case RuntimeMutationDirectAssignment:
		left, _, operator, ok := assignmentParts(claim.Source)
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
	policy pkpolicy.NamePolicy,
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
	policy pkpolicy.NamePolicy,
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

func runtimeMutationHasDeclarationWithPolicy(target string, declarations []MutationDeclaration, policy pkpolicy.NamePolicy) bool {
	rawName, _ := runtimeMutationTargetShape(target)
	name, ok := policy.Normalize(pkpolicy.NameVariables, rawName)
	if !ok {
		return false
	}
	for _, declaration := range declarations {
		declarationName, declarationOK := policy.Normalize(pkpolicy.NameVariables, declaration.Name)
		if declarationOK && declarationName == name && !runtimeMutationLocalSizeDeclaration(name, declaration.Source) {
			return true
		}
	}
	return false
}

func runtimeMutationOperatorMatchesWithPolicy(operator string, declarations []MutationDeclaration, target string, policy pkpolicy.NamePolicy) bool {
	stringTarget, known := runtimeMutationDeclarationStringWithPolicy(target, declarations, policy)
	if !known {
		return runtimeMutationImplicitLocalWithPolicy(target, policy)
	}
	if operator == "++" || operator == "--" {
		return !stringTarget
	}
	_, valid := contracts.AssignmentFor(operator).RequiresString(stringTarget)
	return valid
}

func OperatorMatchesWithPolicy(operator string, declarations []MutationDeclaration, target string, policy pkpolicy.NamePolicy) bool {
	return runtimeMutationOperatorMatchesWithPolicy(operator, declarations, target, policy)
}

func runtimeMutationCommand(kind RuntimeMutationKind) string {
	if kind == RuntimeMutationNamedVarSetEx {
		return "VARSETEX"
	}
	return "SETVAR"
}

func runtimeMutationTargetMatchesWithPolicy(source, target string, policy pkpolicy.NamePolicy) bool {
	actual, ok := runtimeMutationCanonicalTargetWithPolicy(source, policy)
	return ok && actual == target
}

func runtimeMutationCall(source string) (string, []string, bool) {
	source = strings.TrimSpace(source)
	if _, right, _, assignment := assignmentParts(source); assignment {
		source = right
	}
	if name, arguments, ok := runtimeMutationCallExpression(source); ok {
		return name, arguments, true
	}
	name, arguments := cfg.CommandWithPolicy(source, pkpolicy.DefaultSyntaxPolicy())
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
	contract, ok := contracts.VerifierCommandContractAnyRuntime(name, len(arguments))
	return ok && contract.Disposition == "modeled" && contract.Transfer == "variable-write"
}

func runtimeMutationLiteralTargetWithPolicy(source string, policy pkpolicy.NamePolicy) (string, bool) {
	return runtimeMutationLiteralTargetWithPolicyAndSyntax(source, policy, pkpolicy.DefaultSyntaxPolicy())
}

func runtimeMutationLiteralTargetWithPolicyAndSyntax(source string, policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) (string, bool) {
	value := ""
	ok := withSourceExpressionNamePolicy(source, policy, syntax, func(expression pksyntax.Ref) bool {
		if expression.Node().Kind != pksyntax.String {
			return false
		}
		value = expression.Symbol()
		return true
	})
	if !ok || value == "" {
		return "", false
	}
	return runtimeMutationCanonicalTargetWithPolicyAndSyntax(value, policy, syntax)
}

func runtimeMutationCanonicalTargetWithPolicy(source string, policy pkpolicy.NamePolicy) (string, bool) {
	return runtimeMutationCanonicalTargetWithPolicyAndSyntax(source, policy, pkpolicy.DefaultSyntaxPolicy())
}

func runtimeMutationCanonicalTargetWithPolicyAndSyntax(source string, policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) (string, bool) {
	result := ""
	ok := withSourceExpressionNamePolicy(source, policy, syntax, func(expression pksyntax.Ref) bool {
		node := expression.Node()
		switch node.Kind {
		case pksyntax.Identifier:
			result, _ = storage.ScopedName(policy, expression.Symbol(), "")
			return result != ""
		case pksyntax.Array:
			result, _ = storage.ScopedName(policy, expression.Symbol(), "")
			if result == "" || node.Count == 0 {
				return false
			}
			for index := 0; index < int(node.Count); index++ {
				value, exact := runtimeMutationExactInteger(expression.Arg(index))
				if !exact {
					return false
				}
				result += ":" + strconv.Itoa(value)
			}
			return true
		default:
			return false
		}
	})
	if !ok {
		return "", false
	}
	return result, true
}

func runtimeMutationExactInteger(expression pksyntax.Ref) (int, bool) {
	if !constantIntegerExpression(expression, 0) {
		return 0, false
	}
	result, status := pksyntax.EvaluateConstant(expression, nil, pkpolicy.DefaultNamePolicy())
	if status != pksyntax.ConstantKnown || result.Kind != value.IntegerValue || !result.Constant() {
		return 0, false
	}
	return result.Min, true
}

func constantIntegerExpression(expression pksyntax.Ref, depth int) bool {
	if !expression.Valid() || depth >= pksyntax.MaxExpressionDepth {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case pksyntax.Integer:
		return true
	case pksyntax.Unary:
		switch expression.Symbol() {
		case "+", "-", "!", "~":
			return constantIntegerExpression(expression.Child(node.Left), depth+1)
		}
	case pksyntax.Binary:
		switch expression.Symbol() {
		case "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>":
			return constantIntegerExpression(expression.Child(node.Left), depth+1) && constantIntegerExpression(expression.Child(node.Right), depth+1)
		}
	}
	return false
}

func runtimeMutationCanonicalClaimTargetWithPolicy(target string, policy pkpolicy.NamePolicy) string {
	return runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(target, policy, pkpolicy.DefaultSyntaxPolicy())
}

func runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(target string, policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) string {
	target, ok := runtimeMutationCanonicalTargetWithPolicyAndSyntax(target, policy, syntax)
	if !ok {
		return ""
	}
	return target
}

func runtimeMutationValueMatchesWithPolicy(arguments []string, kind RuntimeMutationKind, declarations []MutationDeclaration, target string, policy pkpolicy.NamePolicy) bool {
	if len(arguments) < 2 {
		return false
	}
	stringTarget, known := runtimeMutationDeclarationStringWithPolicy(target, declarations, policy)
	if !known {
		return false
	}
	valueString := false
	parsed := withSourceExpression(arguments[1], func(expression pksyntax.Ref) bool {
		valueString = expression.Node().Kind == pksyntax.String
		return expression.Node().Kind == pksyntax.String || expression.Node().Kind == pksyntax.Integer
	})
	return parsed && valueString == stringTarget
}

func runtimeMutationDeclarationStatusWithPolicy(target string, declarations []MutationDeclaration, policy pkpolicy.NamePolicy) RuntimeMutationStatus {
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

func runtimeMutationDeclarationStringWithPolicy(target string, declarations []MutationDeclaration, policy pkpolicy.NamePolicy) (bool, bool) {
	match, found := runtimeMutationDeclarationWithPolicy(target, declarations, policy)
	if !found {
		if runtimeMutationHasDeclarationWithPolicy(target, declarations, policy) {
			return false, false
		}
		contract, ok := runtimeMutationSystemContractWithPolicy(target, policy)
		return (contract.Value == contracts.VariableString), ok
	}
	return match.stringValue, found
}

type runtimeMutationDeclarationInfo struct {
	constant, stringValue bool
	rank                  int
}

func runtimeMutationDeclarationWithPolicy(target string, declarations []MutationDeclaration, policy pkpolicy.NamePolicy) (runtimeMutationDeclarationInfo, bool) {
	rawTargetName, indexes := runtimeMutationTargetShape(target)
	targetName, targetOK := policy.Normalize(pkpolicy.NameVariables, rawTargetName)
	if !targetOK || targetName == "" {
		return runtimeMutationDeclarationInfo{}, false
	}
	var result runtimeMutationDeclarationInfo
	found := false
	for _, declaration := range declarations {
		declarationName, declarationOK := policy.Normalize(pkpolicy.NameVariables, declaration.Name)
		if !declarationOK || declarationName != targetName {
			continue
		}
		if runtimeMutationLocalSizeDeclaration(targetName, declaration.Source) {
			continue
		}
		info, declarationName, ok := runtimeMutationParseDeclaration(declaration.Source)
		declarationName, declarationOK = policy.Normalize(pkpolicy.NameVariables, declarationName)
		implicitZero := info.rank == 0 && target == rawTargetName+":0"
		if !ok || !declarationOK || declarationName != targetName ||
			indexes > 0 && indexes != info.rank && !implicitZero {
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
	command, _ := cfg.CommandWithPolicy(pksyntax.TrimSpace(declaration, pkpolicy.DefaultSyntaxPolicy()), pkpolicy.DefaultSyntaxPolicy())
	return name == "LOCAL" && command == "#LOCALSIZE" || name == "LOCALS" && command == "#LOCALSSIZE"
}

func runtimeExactMutationTargetWithPolicy(target string, declarations []MutationDeclaration, policy pkpolicy.NamePolicy) (runtimeMutationDeclarationInfo, bool) {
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
		constant: !contract.Writable, stringValue: (contract.Value == contracts.VariableString), rank: indexes,
	}, true
}

func runtimeMutationParseDeclaration(source string) (runtimeMutationDeclarationInfo, string, bool) {
	command, rest := cfg.CommandWithPolicy(pksyntax.TrimSpace(source, pkpolicy.DefaultSyntaxPolicy()), pkpolicy.DefaultSyntaxPolicy())
	if command != "#DIM" && command != "#DIMS" {
		return runtimeMutationDeclarationInfo{}, "", false
	}
	before, _, _ := strings.Cut(rest, ",")
	before, _, _ = strings.Cut(before, "=")
	fields := pksyntax.Fields(before, pkpolicy.DefaultSyntaxPolicy())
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
	name := pksyntax.TrimSpace(fields[len(fields)-1], pkpolicy.DefaultSyntaxPolicy())
	if name == "" {
		return runtimeMutationDeclarationInfo{}, "", false
	}
	return info, name, true
}

func runtimeMutationSystemStatusWithPolicy(target string, policy pkpolicy.NamePolicy) RuntimeMutationStatus {
	contract, known := runtimeMutationSystemContractWithPolicy(target, policy)
	if !known {
		return RuntimeMutationUnknown
	}
	if !contract.Writable {
		return RuntimeMutationRejected
	}
	return RuntimeMutationCertified
}

func runtimeMutationSystemContractWithPolicy(target string, policy pkpolicy.NamePolicy) (contracts.SystemVariableSpec, bool) {
	rawName, indexes := runtimeMutationTargetShape(target)
	name, ok := policy.Normalize(pkpolicy.NameVariables, rawName)
	if !ok {
		return contracts.SystemVariableSpec{}, false
	}
	contract, known := contracts.SystemVariable(key(name))
	return contract, known && (indexes == 0 || runtimeSystemTargetRank(contract, indexes))
}

func runtimeSystemTargetRank(contract contracts.SystemVariableSpec, indexes int) bool {
	return indexes == int(contract.Rank) || contract.Storage == contracts.VariableCharacter && indexes == int(contract.Rank)+1
}

func runtimeMutationImplicitLocalWithPolicy(target string, policy pkpolicy.NamePolicy) bool {
	rawName, indexes := runtimeMutationTargetShape(target)
	name, ok := policy.Normalize(pkpolicy.NameVariables, rawName)
	if !ok {
		return false
	}
	if name == "" || indexes != 0 {
		return false
	}
	_, system := systemVariableNames[name]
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

func key(source string) string { return strings.ToUpper(strings.TrimSpace(source)) }
func assignmentParts(source string) (string, string, string, bool) {
	return pksyntax.AssignmentParts(source, pkpolicy.DefaultSyntaxPolicy())
}
func withSourceExpressionNamePolicy(source string, names pkpolicy.NamePolicy, syntaxPolicy pkpolicy.SyntaxPolicy, use func(pksyntax.Ref) bool) bool {
	expression, ok := pksyntax.Parse(&pksyntax.Arena{}, source, names, syntaxPolicy)
	return ok && use(expression)
}
func withSourceExpression(source string, use func(pksyntax.Ref) bool) bool {
	return withSourceExpressionNamePolicy(source, pkpolicy.DefaultNamePolicy(), pkpolicy.DefaultSyntaxPolicy(), use)
}

func CallExpression(source string) (string, []string, bool) {
	return runtimeMutationCallExpression(source)
}
func Arguments(source string) ([]string, bool) { return runtimeMutationArguments(source) }
func ExactInteger(expression pksyntax.Ref) (int, bool) {
	return runtimeMutationExactInteger(expression)
}
func TargetShape(target string) (string, int) { return runtimeMutationTargetShape(target) }
func CanonicalTargetWithPolicy(source string, names pkpolicy.NamePolicy) (string, bool) {
	return runtimeMutationCanonicalTargetWithPolicy(source, names)
}
func CanonicalTargetWithSyntax(source string, names pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) (string, bool) {
	return runtimeMutationCanonicalTargetWithPolicyAndSyntax(source, names, syntax)
}
func ClosingParen(source string, open int) (int, bool) {
	return runtimeMutationClosingParen(source, open)
}

var systemVariableNames = func() map[string]struct{} {
	names := make(map[string]struct{})
	for _, spec := range contracts.SystemVariableSpecs() {
		names[spec.Name] = struct{}{}
	}
	return names
}()
