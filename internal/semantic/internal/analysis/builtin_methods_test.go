package analysis

import (
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestBuiltinMethodShapeContracts(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 1, Column: 1}
	contract := &contracts.MethodContract{Min: 1, Max: 2}
	issues, proceed, countOnly := contracts.CheckBuiltinMethodShape(at, "M", nil, contract, nil)
	if len(issues) != 1 || proceed || countOnly || !contains(issues[0].Message, "1 to 2 expected") {
		t.Fatalf("arity result = %#v, %v, %v", issues, proceed, countOnly)
	}
	issues, proceed, countOnly = contracts.CheckBuiltinMethodShape(at, "M", []string{"", "x"}, contract, map[int]int{2: 1})
	if len(issues) != 1 || !proceed || !countOnly || !contains(issues[0].Message, "cannot be omitted") {
		t.Fatalf("count result = %#v, %v, %v", issues, proceed, countOnly)
	}
	issues, proceed, _ = contracts.CheckBuiltinMethodShape(at, "M", []string{"x"}, nil, map[int]int{2: 1})
	if len(issues) != 1 || proceed || !contains(issues[0].Message, "reference-defined counts") {
		t.Fatalf("invalid count result = %#v, %v", issues, proceed)
	}
}

func TestNamedMutationRuntimeEffects(t *testing.T) {
	result := analyzeSPCharacterSource(t, "", "@MAIN\n#DIM VALUE\n#DIM CONST LOCKED = 0\nSETVAR \"VALUE\", 1\nSETVAR \"LOCKED\", 1\nSETVAR DYNAMIC, 1\n")
	var got []model.RuntimeEffectStatus
	for _, effect := range result.RuntimeEffects {
		if effect.Family == model.RuntimeEffectNamedVariable {
			got = append(got, effect.Status)
		}
	}
	want := []model.RuntimeEffectStatus{
		model.RuntimeEffectCertified, model.RuntimeEffectRejected, model.RuntimeEffectUnknown,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("named mutation effects = %#v, want %#v; all = %#v", got, want, result.RuntimeEffects)
	}
}

func TestBuiltinMethodTypeContracts(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 1, Column: 1}
	contract := contracts.MethodContract{Strings: []bool{true, false}, Optional: map[int]bool{1: true}}
	arguments := []model.Argument{
		{Source: "1", ValueKnown: true},
		{Source: `"s"`, ValueKnown: true, ValueString: true},
	}
	issues := contracts.CheckBuiltinMethodTypes(at, "M", arguments, contract, false)
	if len(issues) != 2 || !contains(issues[0].Message, "wrong value type") {
		t.Fatalf("type issues = %#v", issues)
	}
	arguments[1] = model.Argument{}
	if issues := contracts.CheckBuiltinMethodTypes(at, "RAND", arguments, contract, true); len(issues) != 1 {
		t.Fatalf("RAND optional arguments = %#v", issues)
	}
}
