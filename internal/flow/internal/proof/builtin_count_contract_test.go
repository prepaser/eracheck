package proof

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

func TestBuiltinCountContractRequiredArguments(t *testing.T) {
	spec, ok := flowir.LookupBuiltinSpec("GCLEAR")
	if !ok {
		t.Fatal("GCLEAR is absent from the builtin registry")
	}
	issues, valid, typed := contracts.CheckBuiltinMethodShape(
		model.Location{}, "GCLEAR", []string{"1", "", "0", "0", "0", "0"},
		spec.Contract, spec.CountContractsForEngine("emuera-em"),
	)
	if !valid || !typed || len(issues) != 1 || issues[0].Code != "ERA178" {
		t.Fatalf("GCLEAR diagnostic = %#v, valid=%v typed=%v", issues, valid, typed)
	}
}
