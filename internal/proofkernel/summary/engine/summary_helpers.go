package engine

import (
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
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

func builtinResultForProfile(profile value2.EngineProfile, name string, args []value2.Value) (value2.Value, bool) {
	if name == "RAND" && len(args) == 1 && args[0].Constant() && args[0].Min > 0 {
		return Interval(0, args[0].Min-1), true
	}
	if name == "TOUPPER" || name == "TOLOWER" {
		if len(args) != 1 || args[0].Kind != value2.StringValue || !summaryVerifierASCII(args[0].Text) {
			return Unknown(), false
		}
		if profile != value2.EngineEmueraEM && name == "TOUPPER" && strings.Contains(args[0].Text, "i") ||
			profile != value2.EngineEmueraEM && name == "TOLOWER" && strings.Contains(args[0].Text, "I") {
			return Unknown(), false
		}
		if name == "TOUPPER" {
			return String(strings.ToUpper(args[0].Text)), true
		}
		return String(strings.ToLower(args[0].Text)), true
	}
	if name == "TOSTR" && (len(args) != 1 || !args[0].Constant() || profile != value2.EngineEmueraEM && args[0].Min < 0) {
		return Unknown(), false
	}
	if name == "ABS" && len(args) == 1 && args[0].Constant() && args[0].Min != math.MinInt {
		if args[0].Min < 0 {
			return Constant(-args[0].Min), true
		}
		return args[0], true
	}
	if name == "SIGN" && len(args) == 1 && args[0].Constant() {
		value := 0
		if args[0].Min > 0 {
			value = 1
		}
		if args[0].Min < 0 {
			value = -1
		}
		return Constant(value), true
	}
	if name == "TOSTR" && len(args) == 1 && args[0].Constant() {
		return String(strconv.Itoa(args[0].Min)), true
	}
	return Unknown(), false
}

func summaryVerifierASCII(text string) bool {
	for _, character := range text {
		if character > 0x7f {
			return false
		}
	}
	return true
}
