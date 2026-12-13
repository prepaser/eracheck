package contracts

import "testing"

func TestMethodCommandFallbackAvailability(t *testing.T) {
	output, ok := Builtin("OUTPUTLOG")
	if !ok {
		t.Fatal("OUTPUTLOG missing")
	}
	for _, engine := range []string{"emuera-em", "emuera-1824"} {
		if !BuiltinCommandAvailable(output, engine) || !BuiltinSemanticsAvailableForCommand(output, engine) {
			t.Errorf("OUTPUTLOG unavailable in %s", engine)
		}
	}
	if BuiltinSemanticsAvailableForCommand(output, "common") {
		t.Fatal("different explicit and fallback command semantics were joined")
	}
	power, ok := Builtin("POWER")
	if !ok || !BuiltinSemanticsAvailableForCommand(power, "common") {
		t.Fatal("shared explicit POWER command unavailable")
	}
	abs, ok := Builtin("ABS")
	if !ok || !BuiltinSemanticsAvailableForCommand(abs, "common") {
		t.Fatal("shared method fallback unavailable")
	}
}
