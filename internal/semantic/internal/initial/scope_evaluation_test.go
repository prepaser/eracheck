package initial

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLocalArrayInitializerUsesScopeAfterLiteral(t *testing.T) {
	host := newTestHost()
	host.globals["USER_C"] = model.GlobalSymbol{Name: "USER_C", Known: true, Count: 1, Constant: true, Dimensions: []int{1}}
	local := model.VariableSymbol{Name: "USER_A", Function: "F", Count: 1, TypeKnown: true, Dimensions: []int{3}}
	scope := host.addScope("F", map[string]model.VariableSymbol{"USER_A": local})
	state := NewState(host)
	state.facts.globalValues["USER_C"] = scalarFact{value: 7, known: true, exact: true}
	state.recordLocal(LocalDeclaration{
		Scope: scope,
		Name:  "USER_A",
		Declaration: model.DeclarationSyntax{
			Command: "#DIM", Name: "USER_A", HasInitializer: true,
			InitializerSource: "2,USER_C+1,-5", InitializerCount: 3,
		},
		Symbol: local,
	})
	for index, want := range []int{2, 8, -5} {
		value, known, exact, fault := state.facts.LocalArrayElement(scope, "USER_A", index)
		if !known || !exact || fault != "" || value != want {
			t.Fatalf("element %d = (%d,%v,%v,%q), want %d", index, value, known, exact, fault, want)
		}
	}
}
