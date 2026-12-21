package engine

import (
	"strings"
	"unicode"
	"unicode/utf8"

	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func validZeroDivisionSummaryArity(provided int, state summaryState, syntaxes ...policy.SyntaxPolicy) bool {
	if provided > len(state.parameters) {
		return false
	}
	syntaxPolicy := defaultSyntaxPolicy()
	if len(syntaxes) != 0 {
		syntaxPolicy = syntaxes[0]
	}
	for index := provided; index < len(state.parameters); index++ {
		if index >= len(state.parameterOptional) || !state.parameterOptional[index] || index < len(state.refParameters) && state.refParameters[index] || index >= len(state.parameterDefaults) || state.parameterDefaults[index] == "" {
			return false
		}
		if !withSourceExpressionNamePolicy(state.parameterDefaults[index], state.namePolicy, syntaxPolicy, func(expression summaryExprRef) bool { _, ok := evalCompactSourceConstant(expression); return ok }) {
			return false
		}
	}
	return true
}

func join(left, right value2.Value) value2.Value {
	if left.Kind != right.Kind {
		return Unknown()
	}
	if left.Kind == value2.StringValue {
		if left.Text == right.Text {
			return left
		}
		return Unknown()
	}
	if left.Known() {
		return Interval(minValue(left.Min, right.Min), maxValue(left.Max, right.Max))
	}
	return Unknown()
}

func minValue(left, right int) int {
	if left < right {
		return left
	}
	return right
}
func maxValue(left, right int) int {
	if left > right {
		return left
	}
	return right
}

func constIdentifier(name string) bool {
	if name == "" || strings.ContainsAny(name, " \t\r\n,=():+-*/%!<>&|?#^~;\"'") {
		return false
	}
	switch key(name) {
	case "CONST", "REF", "DYNAMIC", "STATIC", "GLOBAL", "SAVEDATA", "CHARADATA":
		return false
	}
	first, _ := utf8.DecodeRuneInString(name)
	return first != 0 && first != utf8.RuneError && utf8.ValidString(name) && !unicode.IsDigit(first)
}

func constDeclarationEqual(source string) int {
	depth, quoted, escaped := 0, false, false
	for index := 0; index < len(source); index++ {
		ch := source[index]
		if quoted {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '\'' {
				quoted = false
			}
			continue
		}
		switch ch {
		case '\'':
			quoted = true
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '=':
			if depth == 0 {
				return index
			}
		}
	}
	return -1
}

func verifierContractForCall(name string, kind pkcontracts.VerifierContractKind, profile value2.EngineProfile, arity int) (pkcontracts.Contract, bool) {
	return pkcontracts.VerifierContractForCall(name, kind, profile, arity)
}

func BuiltinResultForProfile(profile value2.EngineProfile, name string, args []value2.Value) (value2.Value, bool) {
	switch name {
	case "TOUPPER", "TOLOWER", "TOSTR":
		return expr.BuiltinResultForProfile(profile, name, args)
	default:
		return value2.IntegerBuiltinRange(name, args)
	}
}
