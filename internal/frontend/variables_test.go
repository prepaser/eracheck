package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestCharacterVariableTaxonomyMatchesRuntimeContracts(t *testing.T) {
	for _, spec := range contracts.SystemVariableSpecs() {
		want := spec.Modeled && spec.Storage == contracts.VariableCharacter && spec.Rank > 0
		if got := model.IsCharacterVariable(spec.Name); got != want {
			t.Errorf("character variable %q = %t, want %t", spec.Name, got, want)
		}
	}
}
