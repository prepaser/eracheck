package proof

import (
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestResetCFGConstantStateDropsFunctionFacts(t *testing.T) {
	values, abstract, readonly := cfgConstantState(map[string]int{"GLOBAL": 3})
	values["LOCAL"] = 4
	abstract["LOCAL"] = flowvalue.Constant(4)
	readonly["LOCAL"] = true
	resetCFGConstantState(values, abstract, readonly, map[string]int{"NEXT": 5})
	for _, name := range []string{"LOCAL", "GLOBAL"} {
		if _, ok := values[name]; ok {
			t.Fatalf("%s remained in concrete state", name)
		}
		if _, ok := abstract[name]; ok {
			t.Fatalf("%s remained in abstract state", name)
		}
		if readonly[name] {
			t.Fatalf("%s remained readonly", name)
		}
	}
	if values["NEXT"] != 5 || !readonly["NEXT"] ||
		!abstract["CHARANUM"].Known() {
		t.Fatalf("reset state = %#v, %#v, %#v", values, abstract, readonly)
	}
}
