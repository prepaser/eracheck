package lineage

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func verifyRuntimeFormattedIncrement(w RuntimeFactWitness, statement RuntimeStatementPreservationWitness) (bool, bool) {
	left, right, operator, assigned := summarySourceAssignmentParts(w.Source)
	if !assigned || operator != "=" {
		return false, false
	}
	method, arguments, ok := sourceFormattedIncrementCall(right, w.NamePolicy, w.SyntaxPolicy)
	if !ok {
		return false, false
	}
	var destination string
	if !withSourceExpressionNamePolicy(left, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceIdentifier {
			return false
		}
		destination = expression.symbol()
		return true
	}) || !simpleNestedDeclaration(destination, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, false) ||
		w.NamePolicy.Equal(NameVariables, destination, w.Target) ||
		!simpleNestedDeclaration(w.Target, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, false) ||
		!runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) ||
		statement.FunctionShadowAuthority.Shadows(method, w.NamePolicy) {
		return true, false
	}
	contract, ok := verifierContractForCall(method, VerifierMethodKind, statement.Profile, len(arguments))
	if !ok || contract.Disposition != "modeled" || contract.Effect != "pure-or-read" || contract.Transfer != "none" || len(contract.MutationTargets) != 0 {
		return true, false
	}
	if _, ok := nestedIncrementSourceAuthenticated(w, destination); !ok {
		return true, false
	}
	index := 0
	if method == "REGEXPMATCH" {
		index = 1
	}
	formatted := trimSyntaxSpace(arguments[index], w.SyntaxPolicy)
	if len(formatted) < 5 || !strings.HasPrefix(formatted, `@"{`) || !strings.HasSuffix(formatted, `}"`) {
		return true, false
	}
	fragment := trimSyntaxSpace(formatted[3:len(formatted)-2], w.SyntaxPolicy)
	return true, withSourceExpressionNamePolicy(fragment, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceUnary {
			return false
		}
		delta := 0
		switch expression.symbol() {
		case "++", "++post":
			delta = 1
		case "--", "--post":
			delta = -1
		default:
			return false
		}
		target := expression.child(expression.node().left)
		return target.valid() && target.node().kind == sourceIdentifier &&
			w.NamePolicy.Equal(NameVariables, target.symbol(), w.Target) && binary("+", w.Previous, Constant(delta)) == w.Value
	})
}

func sourceFormattedIncrementCall(source string, names NamePolicy, tokens SyntaxPolicy) (string, []string, bool) {
	source = trimSyntaxSpace(source, tokens)
	open := strings.IndexByte(source, '(')
	if open <= 0 || !strings.HasSuffix(source, ")") {
		return "", nil, false
	}
	raw := trimSyntaxSpace(source[:open], tokens)
	method := ""
	for _, candidate := range []string{"STRLENS", "REGEXPMATCH"} {
		if names.Equal(NameFunctions, raw, candidate) {
			method = candidate
			break
		}
	}
	if method == "" {
		return "", nil, false
	}
	arguments, ok := syntax.SplitTopLevel(source[open+1 : len(source)-1])
	if !ok || method == "STRLENS" && len(arguments) != 1 || method == "REGEXPMATCH" && len(arguments) != 2 {
		return "", nil, false
	}
	if method == "REGEXPMATCH" {
		literal := trimSyntaxSpace(arguments[0], tokens)
		if !strings.HasPrefix(literal, `"`) || !withSourceExpressionNamePolicy(literal, names, tokens, func(expression summaryExprRef) bool {
			return expression.node().kind == sourceString
		}) {
			return "", nil, false
		}
	}
	return method, arguments, true
}
