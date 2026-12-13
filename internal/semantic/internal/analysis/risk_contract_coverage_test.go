package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestRiskNestedBuiltinTypeRequiresRuntimeAvailability(t *testing.T) {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, "HOTKEY_STATE(1)")
	if !ok {
		t.Fatal("failed to parse nested builtin expression")
	}
	node, ok := store.Node(id)
	if !ok {
		t.Fatal("missing parsed call node")
	}
	analyzer := projectAnalyzer{
		config: model.Config{Engine: "emuera-1824"},
		names:  symbols.NewPolicy(model.RuntimeSettings{}),
	}
	analyzer.symbols = testSymbolIndex(analyzer.names, nil, nil)
	if _, known := analyzer.expressionCallValueType(&store, node); known {
		t.Fatal("unavailable builtin type was certified in 1824 profile")
	}
	analyzer.config.Engine = "emuera-em"
	if _, known := analyzer.expressionCallValueType(&store, node); !known {
		t.Fatal("available EM builtin type was not certified")
	}
}

func TestRiskNestedBuiltinUserFunctionShadowWinsBeforeAvailability(t *testing.T) {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, "HOTKEY_STATE(1)")
	if !ok {
		t.Fatal("failed to parse shadow expression")
	}
	node, ok := store.Node(id)
	if !ok {
		t.Fatal("missing shadow call node")
	}
	analyzer := projectAnalyzer{
		config: model.Config{Engine: "emuera-1824"},
		names:  symbols.NewPolicy(model.RuntimeSettings{}),
		result: model.SemanticResult{Functions: []model.FunctionSymbol{{
			Name: "HOTKEY_STATE", Expression: true, StringReturn: true, Definite: true,
		}}},
	}
	analyzer.symbols = testSymbolIndex(analyzer.names, analyzer.result.Functions, nil)
	if stringValue, known := analyzer.expressionCallValueType(&store, node); !known || !stringValue {
		t.Fatalf("user function shadow was not preserved: %t/%v", stringValue, known)
	}
}
