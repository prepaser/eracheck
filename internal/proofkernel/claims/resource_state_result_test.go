package claims

import "testing"

func TestVerifyResourceStateResult(t *testing.T) {
	contracts := map[string]Contract{
		"DT_CLEAR": {
			Disposition: "modeled", ResourceFamily: "datatable", MinArity: 1, MaxArity: 1,
			StateResults: StateResults{
				Absent:   StateResult{Kind: StateResultInteger, Integer: -1},
				Present:  StateResult{Kind: StateResultInteger, Integer: 1},
				Profiles: StateResultProfiles{EmueraEM: true},
			},
		},
		"DT_TOXML": {
			Disposition: "modeled", ResourceFamily: "datatable", MinArity: 1, MaxArity: 1,
			StateResults: StateResults{
				Absent:   StateResult{Kind: StateResultString, String: ""},
				Profiles: StateResultProfiles{EmueraEM: true},
			},
		},
		"SPRITEWIDTH": {
			Disposition: "modeled", ResourceFamily: "sprite", MinArity: 1, MaxArity: 1,
			StateResults: StateResults{
				Absent:   StateResult{Kind: StateResultInteger, Integer: 0},
				Profiles: StateResultProfiles{EmueraEM: true, Emuera1824: true},
			},
		},
	}
	for _, test := range []struct {
		name string
		w    ResourceStateResultWitness
		want bool
	}{
		{"absent integer", ResourceStateResultWitness{Source: `DT_CLEAR("table")`, Engine: EngineEmueraEM, Family: "datatable", Key: "table", Value: Constant(-1)}, true},
		{"present integer", ResourceStateResultWitness{Source: `RESULT = DT_CLEAR("table")`, Engine: EngineEmueraEM, Family: "datatable", Key: "table", Present: true, Value: Constant(1)}, true},
		{"absent string", ResourceStateResultWitness{Source: `DT_TOXML "table"`, Engine: EngineEmueraEM, Family: "datatable", Key: "table", Value: String("")}, true},
		{"sprite absent em", ResourceStateResultWitness{Source: `SPRITEWIDTH("asset")`, Engine: EngineEmueraEM, Family: "sprite", Key: "ASSET", Value: Constant(0)}, true},
		{"sprite absent 1824", ResourceStateResultWitness{Source: `SPRITEWIDTH("asset")`, Engine: EngineEmuera1824, Family: "sprite", Key: "ASSET", Value: Constant(0)}, true},
		{"dynamic key", ResourceStateResultWitness{Source: `DT_CLEAR(NAME)`, Engine: EngineEmueraEM, Family: "datatable", Key: "table", Value: Constant(-1)}, false},
		{"wrong arity", ResourceStateResultWitness{Source: `DT_CLEAR("table", 1)`, Engine: EngineEmueraEM, Family: "datatable", Key: "table", Value: Constant(-1)}, false},
		{"wrong family", ResourceStateResultWitness{Source: `DT_CLEAR("table")`, Engine: EngineEmueraEM, Family: "map", Key: "table", Value: Constant(-1)}, false},
		{"wrong engine", ResourceStateResultWitness{Source: `DT_CLEAR("table")`, Engine: EngineCommon, Family: "datatable", Key: "table", Value: Constant(-1)}, false},
		{"datatable unavailable profile", ResourceStateResultWitness{Source: `DT_CLEAR("table")`, Engine: EngineEmuera1824, Family: "datatable", Key: "table", Value: Constant(-1)}, false},
		{"wrong key", ResourceStateResultWitness{Source: `DT_CLEAR("table")`, Engine: EngineEmueraEM, Family: "datatable", Key: "other", Value: Constant(-1)}, false},
		{"wrong state", ResourceStateResultWitness{Source: `DT_CLEAR("table")`, Engine: EngineEmueraEM, Family: "datatable", Key: "table", Present: true, Value: Constant(-1)}, false},
		{"wrong result", ResourceStateResultWitness{Source: `DT_CLEAR("table")`, Engine: EngineEmueraEM, Family: "datatable", Key: "table", Value: Constant(1)}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := verifyResourceStateResult(test.w, contracts); got != test.want {
				t.Fatalf("verifyResourceStateResult(%#v) = %v, want %v", test.w, got, test.want)
			}
		})
	}
}

func TestVerifyResourceStateResultRejectsContractMutation(t *testing.T) {
	witness := ResourceStateResultWitness{
		Source: `DT_CLEAR("table")`, Engine: EngineEmueraEM,
		Family: "datatable", Key: "table", Value: Constant(-1),
	}
	contracts := map[string]Contract{
		"DT_CLEAR": {
			Disposition: "modeled", ResourceFamily: "datatable", MinArity: 1, MaxArity: 1,
			StateResults: StateResults{
				Absent:   StateResult{Kind: StateResultInteger, Integer: -1},
				Profiles: StateResultProfiles{EmueraEM: true},
			},
		},
	}
	if !verifyResourceStateResult(witness, contracts) {
		t.Fatal("valid contract was rejected")
	}
	for _, mutate := range []func(*Contract){
		func(contract *Contract) { contract.Disposition = "conservative" },
		func(contract *Contract) { contract.ResourceFamily = "map" },
		func(contract *Contract) { contract.MinArity = 2 },
		func(contract *Contract) {
			contract.StateResults.Absent = StateResult{Kind: StateResultInteger, Integer: 0}
		},
		func(contract *Contract) { contract.StateResults.Absent = StateResult{} },
		func(contract *Contract) { contract.StateResults.Profiles = StateResultProfiles{} },
	} {
		mutated := contracts["DT_CLEAR"]
		mutate(&mutated)
		if verifyResourceStateResult(witness, map[string]Contract{"DT_CLEAR": mutated}) {
			t.Fatal("mutated contract certified result")
		}
	}
}

func TestVerifyResourceStateResultUsesGeneratedContract(t *testing.T) {
	for _, witness := range []ResourceStateResultWitness{
		{Source: `DT_CLEAR("table")`, Engine: EngineEmueraEM, Family: "datatable", Key: "table", Value: Constant(-1)},
		{Source: `DT_CLEAR("table")`, Engine: EngineEmueraEM, Family: "datatable", Key: "table", Present: true, Value: Constant(1)},
		{Source: `DT_TOXML("table")`, Engine: EngineEmueraEM, Family: "datatable", Key: "table", Value: String("")},
		{Source: `SPRITEWIDTH("asset")`, Engine: EngineEmueraEM, Family: "sprite", Key: "ASSET", Value: Constant(0)},
		{Source: `SPRITEWIDTH("asset")`, Engine: EngineEmuera1824, Family: "sprite", Key: "ASSET", Value: Constant(0)},
		{Source: `SPRITEGETCOLOR("asset", 0, 0)`, Engine: EngineEmueraEM, Family: "sprite", Key: "ASSET", Value: Constant(-1)},
		{Source: `SPRITEGETCOLOR("asset", 0, 0)`, Engine: EngineEmuera1824, Family: "sprite", Key: "ASSET", Value: Constant(-1)},
	} {
		if !VerifyResourceStateResult(witness) {
			t.Fatalf("generated contract did not certify %#v", witness)
		}
	}
}
