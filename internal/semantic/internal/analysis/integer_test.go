package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestProjectIntegerEvaluationHonorsUserFunctionBinding(t *testing.T) {
	analyzer := projectAnalyzer{
		config:        model.Config{},
		names:         symbols.NewPolicy(model.RuntimeSettings{}),
		functionNames: map[string]struct{}{"MAX": {}},
	}
	if value, known := analyzer.integer("MAX(-5, 2)"); known {
		t.Fatalf("user MAX was folded as builtin: %d", value)
	}

	analyzer.functionNames = map[string]struct{}{}
	value, known := analyzer.integer("MAX(-5, 2)")
	if !known || value != 2 {
		t.Fatalf("builtin MAX = %d/%v, want 2/true", value, known)
	}
	analyzer.names = symbols.NewPolicy(model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriUnknown})
	if _, known := analyzer.integer("MAX(1, 2)"); known {
		t.Fatal("builtin MAX folded with unknown runtime name policy")
	}
}

func TestProjectIntegerEvaluationFallsBackPastCommandFunction(t *testing.T) {
	policy := symbols.NewPolicy(model.RuntimeSettings{})
	analyzer := projectAnalyzer{
		names: policy, sourcesComplete: true, sourceContentsComplete: true, functionsFinalized: true,
		functionNames: map[string]struct{}{"MAX": {}},
	}
	function := model.FunctionSymbol{Name: "MAX", Definite: true}
	setFunction := func(value model.FunctionSymbol) {
		analyzer.symbols = testSymbolIndex(policy, []model.FunctionSymbol{value}, nil)
	}
	setFunction(function)
	if value, known := analyzer.integer("MAX(-5,2)"); !known || value != 2 {
		t.Fatalf("builtin MAX = %d/%t, want 2/true", value, known)
	}
	for _, update := range []func(*model.FunctionSymbol){
		func(f *model.FunctionSymbol) { f.Expression = true },
		func(f *model.FunctionSymbol) { f.Ambiguous = true },
		func(f *model.FunctionSymbol) { f.Duplicate = true },
		func(f *model.FunctionSymbol) { f.Definite = false },
	} {
		value := function
		update(&value)
		setFunction(value)
		if value, known := analyzer.integer("MAX(-5,2)"); known {
			t.Fatalf("uncertain or expression function folded as builtin: %d", value)
		}
	}
	setFunction(function)
	analyzer.config.Builtins = map[string]bool{"MAX": true}
	if _, known := analyzer.integer("MAX(-5,2)"); known {
		t.Fatal("configured extension was folded as a native builtin")
	}
	analyzer.config.Builtins = nil
	analyzer.functionsFinalized = false
	if _, known := analyzer.integer("MAX(-5,2)"); known {
		t.Fatal("unread function header folded as builtin")
	}
	analyzer.expressionMethods = map[string]bool{}
	if value, known := analyzer.integer("MAX(-5,2)"); !known || value != 2 {
		t.Fatal("known command-only source did not use the builtin during traversal")
	}
	analyzer.expressionMethods["MAX"] = true
	if _, known := analyzer.integer("MAX(-5,2)"); known {
		t.Fatal("possible expression method was folded as the builtin")
	}
}

func TestProjectIntegerEvaluationRejectsOpaqueFunctionNames(t *testing.T) {
	analyzer := projectAnalyzer{
		names: symbols.NewPolicy(model.RuntimeSettings{}), sourceContentsComplete: true,
		functionNames: map[string]struct{}{}, expressionMethods: map[string]bool{}, uncertainLoaderOpaque: true,
	}
	if _, known := analyzer.integer("MAX(-5,2)"); known {
		t.Fatal("opaque possible function name was folded as a builtin")
	}
	analyzer.uncertainLoaderOpaque = false
	if value, known := analyzer.integer("MAX(-5,2)"); !known || value != 2 {
		t.Fatalf("complete observed function names: MAX = %d/%t, want 2/true", value, known)
	}
}

func TestCallValueTypeRejectsUnavailableBuiltin(t *testing.T) {
	analyzer := projectAnalyzer{
		config: model.Config{Engine: "emuera-1824"},
		names:  symbols.NewPolicy(model.RuntimeSettings{}),
	}
	analyzer.symbols = testSymbolIndex(analyzer.names, nil, nil)
	if _, known := analyzer.callValueType("HOTKEY_STATE"); known {
		t.Fatal("EM-only builtin return type was exposed in 1824 profile")
	}
	analyzer.config.Engine = "emuera-em"
	if _, known := analyzer.callValueType("HOTKEY_STATE"); !known {
		t.Fatal("EM builtin return type was lost in EM profile")
	}
}
