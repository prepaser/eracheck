package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestExpressionValueTypeMatrix(t *testing.T) {
	tests := []struct {
		name       string
		source     string
		stringType bool
		known      bool
	}{
		{"integer literal", "1", false, true},
		{"string concatenation", `"a" + "b"`, true, true},
		{"string comparison", `"a" == "b"`, false, true},
		{"numeric arithmetic", "1 + 2", false, true},
		{"mixed binary types", `"a" + 1`, false, false},
		{"string repetition", `"a" * 2`, true, true},
		{"reversed string repetition", `2 * "a"`, true, true},
		{"ordered string comparison", `"a" < "b"`, false, true},
		{"same string conditional", `1 ? "a" # "b"`, true, true},
		{"mixed conditional", `1 ? "a" # 2`, false, false},
		{"unknown call", "UNKNOWN()", false, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			analyzer := newValueTypeTestAnalyzer()
			stringType, known := analyzer.argumentValueType(test.source, false)
			if stringType != test.stringType || known != test.known {
				t.Fatalf("argumentValueType(%q) = (%t, %t), want (%t, %t)", test.source, stringType, known, test.stringType, test.known)
			}
		})
	}
}

func TestExpressionValueTypeUsesUserFunctionBeforeBuiltin(t *testing.T) {
	analyzer := newValueTypeTestAnalyzer()
	analyzer.functionsFinalized = true
	function := model.FunctionSymbol{Name: "TOSTR", Expression: true, StringReturn: true, Definite: true}
	analyzer.symbols.AddFunction(function)
	analyzer.syncSymbolResult()
	if stringType, known := analyzer.argumentValueType("TOSTR(1)", false); !stringType || !known {
		t.Fatalf("user function value type = (%t, %t), want (true, true)", stringType, known)
	}
	function.Ambiguous = true
	analyzer.symbols.SetFunction(0, function)
	analyzer.syncSymbolResult()
	if stringType, known := analyzer.argumentValueType("TOSTR(1)", false); stringType || known {
		t.Fatalf("ambiguous user function value type = (%t, %t), want (false, false)", stringType, known)
	}
}

func newValueTypeTestAnalyzer() *projectAnalyzer {
	return &projectAnalyzer{
		names:   symbols.NewPolicy(model.RuntimeSettings{}),
		symbols: symbols.New(symbols.NewPolicy(model.RuntimeSettings{})),
	}
}
