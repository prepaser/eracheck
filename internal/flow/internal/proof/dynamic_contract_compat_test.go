package proof

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestDynamicBuiltinContractCompatibility(t *testing.T) {
	names := []string{
		"REGEXPMATCH", "REPLACE", "GETBIT", "CHKDATA", "RAND", "EXISTFILE",
		"BARSTR", "ABS", "POWER", "EXPONENT", "SQRT", "CBRT", "LOG", "LOG10",
		"UNICODE", "UNICODEBYTE", "CONVERT", "HOTKEY_STATE", "ENCODETOUNI", "GETCONFIG", "GETCONFIGS", "VARSIZE",
		"COLOR_FROMNAME", "COLOR_FROMRGB", "SETANIMETIMER", "GETVAR", "SETVAR", "ALLSAMES", "ARRAYMSORT", "ARRAYMSORTEX",
		"ERDNAME", "GETMETH", "GETNUM", "STRJOIN", "DT_TOXML", "XML_GET", "XML_GET_BYNAME", "DT_COLUMN_NAMES",
		"DT_SELECT", "MAP_GETKEYS", "DT_ROW_REMOVE", "GDRAWG", "GDRAWSPRITE", "SUMARRAY", "MATCH", "SUMCARRAY",
		"FINDCHARA", "MOUSESKIP", "DT_CELL_SET", "XML_SET", "ENUMFILES", "DT_COLUMN_REMOVE", "XML_ADDNODE",
		"XML_ADDATTRIBUTE", "XML_REMOVENODE", "XML_REMOVEATTRIBUTE", "XML_REPLACE", "ENUMFUNCBEGINSWITH", "ENUMMACROBEGINSWITH", "ENUMVARBEGINSWITH",
	}
	for _, name := range names {
		spec, ok := flowir.LookupBuiltinSpec(name)
		if !ok || spec.Name != name || spec.Kind&contracts.BuiltinMethod == 0 || spec.ContractFamily == contracts.BuiltinContractNone {
			t.Errorf("builtin %q lacks method contract metadata: %#v, %v", name, spec, ok)
		}
	}
	for name, family := range map[string]contracts.BuiltinContractFamily{
		"RAND": contracts.BuiltinContractNumeric, "REPLACE": contracts.BuiltinContractString,
		"DT_ROW_REMOVE": contracts.BuiltinContractResource, "GDRAWG": contracts.BuiltinContractGraphics,
	} {
		spec, _ := flowir.LookupBuiltinSpec(name)
		if spec.ContractFamily != family {
			t.Errorf("builtin %s family = %v, want %v", name, spec.ContractFamily, family)
		}
	}
	if spec, ok := flowir.LookupBuiltinSpec("GROTATE"); !ok || spec.Unsupported != contracts.BuiltinRegistrationDisabled {
		t.Fatalf("disabled GROTATE registration = %#v, %v", spec, ok)
	}
	if _, ok := flowir.LookupBuiltinSpec("NOSUCH"); ok {
		t.Fatal("unknown builtin was registered")
	}
	for _, test := range []struct {
		name  string
		count int
		want  bool
	}{
		{"GCLEAR", 1, false}, {"GCLEAR", 2, true}, {"GCLEAR", 6, true},
	} {
		_, ok := contracts.CountMethodContract(test.name, test.count)
		if ok != test.want {
			t.Fatalf("%s/%d contract presence=%v want %v", test.name, test.count, ok, test.want)
		}
	}
}

func TestDynamicReferenceBoundaryCompatibility(t *testing.T) {
	for _, test := range []struct {
		name  string
		count int
		want  bool
	}{
		{"ARRAYMSORT", 1, true}, {"ARRAYMSORTEX", 2, true}, {"ARRAYMSORTEX", 1, false},
		{"GETVAR", 1, true}, {"SUMARRAY", 1, true}, {"MOUSESKIP", 0, true},
	} {
		spec, ok := flowir.LookupBuiltinSpec(test.name)
		if !ok || spec.Contract == nil {
			t.Fatalf("missing dynamic contract %q", test.name)
		}
		valid := test.count >= spec.Contract.Min && (spec.Contract.Max < 0 || test.count <= spec.Contract.Max)
		if valid != test.want {
			t.Fatalf("%s/%d valid=%v want %v", test.name, test.count, valid, test.want)
		}
	}
}
