package initial

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConstantCycleDiagnosticsIncludeEveryComponentMember(t *testing.T) {
	state := NewState(newTestHost())
	declarations := map[string]model.DeclarationSyntax{
		"USER_A": model.ParseDeclaration("#DIM CONST USER_A = USER_B + USER_C"),
		"USER_B": model.ParseDeclaration("#DIM CONST USER_B = USER_A"),
		"USER_C": model.ParseDeclaration("#DIM CONST USER_C = USER_B"),
	}
	locations := map[string]model.Location{
		"USER_A": {File: "global.erh", Line: 1},
		"USER_B": {File: "global.erh", Line: 2},
		"USER_C": {File: "global.erh", Line: 3},
	}
	for range 10 {
		candidates := state.constantCycleDiagnosticsAt(declarations, locations)
		if len(candidates) != 3 {
			t.Fatalf("cycle diagnostics = %d, want 3: %#v", len(candidates), candidates)
		}
		for index, candidate := range candidates {
			if candidate.At.Line != index+1 {
				t.Fatalf("cycle diagnostics order = %#v", candidates)
			}
		}
	}
}
