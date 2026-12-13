package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestArgumentPreservesNonBreakingSpaceInVariableNames(t *testing.T) {
	for _, name := range []string{"A\u00a0", "\u00a0"} {
		names := symbols.NewPolicy(model.RuntimeSettings{
			Loaded: true, IgnoreCase: model.TriDisabled, CompatiFunctionNoignoreCase: model.TriDisabled,
		})
		globals := []model.GlobalSymbol{{Name: name, Count: 1, Known: true}}
		analyzer := projectAnalyzer{
			names: names, symbols: testSymbolIndex(names, nil, globals),
			result: model.SemanticResult{Globals: globals},
		}

		argument := analyzer.argument(name)
		if argument.Actual.Name != name {
			t.Fatalf("actual name = %q, want %q", argument.Actual.Name, name)
		}
		if !argument.Declared {
			t.Fatalf("NBSP variable %q was not bound to its declaration", name)
		}
	}
}

func TestCallArgumentsPreservesNonBreakingSpaceOnlyActual(t *testing.T) {
	name := "\u00a0"
	arguments := callArguments("CALL", "CALL, "+name)
	if len(arguments) != 1 || model.TrimSyntaxSpace(arguments[0], model.DefaultSyntaxPolicy()) != name {
		t.Fatalf("call arguments = %#v, want the non-breaking-space actual", arguments)
	}
}

func TestIntegerLookupPreservesNonBreakingSpaceInVariableNames(t *testing.T) {
	name := "A\u00a0"
	analyzer := projectAnalyzer{
		names:           symbols.NewPolicy(model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriDisabled}),
		functionContext: functionContext{constants: map[string]int{name: 3}},
	}
	if value, ok := analyzer.integer(name); !ok || value != 3 {
		t.Fatalf("integer(%q) = %d/%v, want 3/true", name, value, ok)
	}
}

func TestFunctionIndexPreservesNonBreakingSpaceInUnknownNames(t *testing.T) {
	name := "F\u00a0"
	analyzer := projectAnalyzer{
		names: symbols.NewPolicy(model.RuntimeSettings{Loaded: true}),
		result: model.SemanticResult{Functions: []model.FunctionSymbol{
			{Name: "F"}, {Name: name},
		}},
	}
	analyzer.symbols = testSymbolIndex(analyzer.names, analyzer.result.Functions, nil)
	if index, ok := analyzer.functionIndex(name); !ok || index != 1 {
		t.Fatalf("functionIndex(%q) = %d/%v, want 1/true", name, index, ok)
	}
}
