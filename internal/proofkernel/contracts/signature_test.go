package contracts

import "testing"

func TestColorCommandOverloads(t *testing.T) {
	for _, name := range []string{"SETCOLOR", "SETBGCOLOR"} {
		for _, profile := range []EngineProfile{EngineCommon, EngineEmueraEM, EngineEmuera1824} {
			for count := 0; count <= 4; count++ {
				arguments := make([]string, count)
				for index := range arguments {
					arguments[index] = "integer"
				}
				variants := ApplicableVerifierContracts(name, VerifierCommandKind, profile, count, arguments)
				if (len(variants) > 0) != (count == 1 || count == 3) {
					t.Errorf("%s profile=%v arity=%d: %d overloads", name, profile, count, len(variants))
				}
			}
			if len(ApplicableVerifierContracts(name, VerifierCommandKind, profile, 1, []string{"string"})) != 0 {
				t.Errorf("%s accepted a string color", name)
			}
		}
	}
}

func TestAuditedMethodSignatureVariants(t *testing.T) {
	for _, test := range []struct {
		name     string
		profile  EngineProfile
		types    []string
		accepted bool
	}{
		{"MONEYSTR", EngineCommon, nil, false},
		{"MONEYSTR", EngineCommon, []string{"integer"}, true},
		{"MONEYSTR", EngineCommon, []string{"integer", "string"}, true},
		{"MONEYSTR", EngineCommon, []string{"integer", "integer"}, false},
		{"ARRAYMSORT", EngineCommon, []string{"variable"}, false},
		{"ARRAYMSORT", EngineEmueraEM, []string{"variable"}, true},
		{"ARRAYMSORT", EngineEmueraEM, []string{"string"}, false},
		{"ARRAYMSORT", EngineEmuera1824, []string{"variable"}, false},
		{"ARRAYMSORT", EngineCommon, []string{"variable", "variable"}, true},
		{"GETNUM", EngineEmueraEM, []string{"variable", "string", "integer"}, true},
		{"GETNUM", EngineEmuera1824, []string{"variable", "string", "integer"}, false},
		{"GETNUM", EngineCommon, []string{"variable", "string", "integer"}, false},
		{"REPLACE", EngineCommon, []string{"string", "string", "string"}, true},
		{"REPLACE", EngineCommon, []string{"string", "string", "string", "integer"}, false},
		{"REPLACE", EngineEmueraEM, []string{"string", "string", "string", "integer"}, true},
		{"REPLACE", EngineEmuera1824, []string{"string", "string", "string", "integer"}, false},
		{"REPLACE", EngineEmueraEM, []string{"string", "string", "variable", "integer"}, true},
		{"REPLACE", EngineCommon, []string{"string", "string", "variable", "integer"}, false},
		{"REPLACE", EngineEmueraEM, []string{"string", "string", "integer", "integer"}, false},
		{"GSETFONT", EngineEmueraEM, []string{"integer", "string"}, true},
		{"GSETFONT", EngineCommon, []string{"integer", "string"}, false},
		{"GSETFONT", EngineCommon, []string{"integer", "string", "integer"}, true},
		{"GSETFONT", EngineEmuera1824, []string{"integer", "string", "integer", "integer"}, false},
		{"GSETPEN", EngineEmueraEM, []string{"integer", "integer", "integer"}, true},
		{"GSETPEN", EngineEmueraEM, []string{"integer", "integer"}, false},
		{"GSETPEN", EngineEmuera1824, []string{"integer", "integer"}, true},
		{"GSETPEN", EngineEmuera1824, []string{"integer", "integer", "integer"}, false},
		{"GSETPEN", EngineCommon, []string{"integer", "integer"}, false},
		{"GSETPEN", EngineCommon, []string{"integer", "integer", "integer"}, false},
		{"RAND", EngineCommon, []string{"integer"}, true},
		{"RAND", EngineCommon, []string{"integer", "integer"}, true},
		{"RAND", EngineCommon, nil, false},
		{"FINDELEMENT", EngineCommon, []string{"variable", "integer"}, true},
		{"FINDELEMENT", EngineCommon, []string{"integer", "integer"}, false},
		{"FINDELEMENT", EngineCommon, []string{"unknown|variable", "integer"}, true},
		{"FINDELEMENT", EngineCommon, []string{"unknown", "integer"}, false},
	} {
		variants := ApplicableVerifierContracts(test.name, VerifierMethodKind, test.profile, len(test.types), test.types)
		if got := len(variants) > 0; got != test.accepted {
			t.Errorf("%s profile=%v types=%v accepted=%t, want %t", test.name, test.profile, test.types, got, test.accepted)
		}
		if test.accepted {
			if _, ok := JoinVerifierContracts(variants); !ok {
				t.Errorf("%s profile=%v types=%v: selected contracts cannot join", test.name, test.profile, test.types)
			}
		}
	}
}
