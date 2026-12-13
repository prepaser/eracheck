package initial

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLoaderArrayMutationRetainsReachedEffects(t *testing.T) {
	for _, tc := range []struct {
		selector        string
		fault, possible bool
		yExact          bool
		y               int
	}{
		{"1", true, false, true, 0},
		{"0", false, false, true, 1},
		{"RAND(2)", false, true, false, 0},
	} {
		host := newTestHost()
		state := NewState(host)
		constants := map[string]int{}
		for _, name := range []string{"USER_X", "USER_Y", "USER_ARR"} {
			host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
			state.facts.globalValues[name] = scalarFact{known: true, exact: true}
			constants[name] = 0
		}
		source := "(++USER_X)+(++USER_ARR:" + tc.selector + ")+(++USER_Y)"
		_, fault, possible := state.ApplyLoaderExpressionMutation("", source, constants)
		if fault != tc.fault || possible != tc.possible {
			t.Fatalf("%s: fault=%v possible=%v", tc.selector, fault, possible)
		}
		if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
			t.Fatalf("%s: reached prefix X=%d known=%v exact=%v", tc.selector, value, known, exact)
		}
		if value, known, exact, _ := state.InitialValue("", "USER_Y"); !known || exact != tc.yExact || exact && value != tc.y {
			t.Fatalf("%s: later Y=%d known=%v exact=%v", tc.selector, value, known, exact)
		}
	}
}

func TestLoaderRankOneZeroAliases(t *testing.T) {
	host := newTestHost()
	host.metadata = true
	host.globals["USER_A"] = model.GlobalSymbol{Name: "USER_A", Known: true, Count: 1, Dimensions: []int{2}}
	state := NewState(host)
	state.facts.globalArrays["USER_A"] = arrayFact{zero: true}
	constants := map[string]int{"COUNT": 0}
	for _, source := range []string{"++COUNT:0", "++COUNT:1", "++USER_A:0", "++USER_A:1"} {
		if _, fault, possible := state.ApplyLoaderExpressionMutation("", source, constants); fault || possible {
			t.Fatalf("%s: fault=%v possible=%v", source, fault, possible)
		}
	}
	if constants["COUNT"] != 1 || constants["USER_A"] != 1 {
		t.Fatalf("bare aliases = %v", constants)
	}
	if _, fault, possible := state.ApplyLoaderExpressionMutation("", "--USER_A", constants); fault || possible {
		t.Fatalf("bare mutation: fault=%v possible=%v", fault, possible)
	}
	for index, want := range []int{0, 1} {
		value, known, exact, _ := state.InitialRuntimeArrayElement("", "USER_A", index)
		if !known || !exact || value != want {
			t.Fatalf("USER_A:%d = %d known=%v exact=%v, want %d", index, value, known, exact, want)
		}
	}
}

func TestLoaderArraySelectorMutationRunsOnce(t *testing.T) {
	host := newTestHost()
	host.globals["USER_A"] = model.GlobalSymbol{Name: "USER_A", Known: true, Count: 1, Dimensions: []int{2}}
	host.globals["USER_I"] = model.GlobalSymbol{Name: "USER_I", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.facts.globalArrays["USER_A"] = arrayFact{zero: true}
	state.facts.globalValues["USER_I"] = scalarFact{known: true, exact: true}
	constants := map[string]int{"USER_I": 0}
	if _, fault, possible := state.ApplyLoaderExpressionMutation("", "++USER_A:(USER_I++)", constants); fault || possible {
		t.Fatalf("fault=%v possible=%v", fault, possible)
	}
	if constants["USER_I"] != 1 {
		t.Fatalf("selector was evaluated more than once: %v", constants)
	}
	if value, known, exact, _ := state.InitialRuntimeArrayElement("", "USER_A", 0); !known || !exact || value != 1 {
		t.Fatalf("USER_A:0 = %d known=%v exact=%v", value, known, exact)
	}
}

func TestRuntimeArrayElementDoesNotImplyConstantFoldability(t *testing.T) {
	host := newTestHost()
	host.metadata = true
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.facts.globalValues["USER_X"] = scalarFact{value: 3, known: true, exact: true}
	if _, known, _, _ := state.InitialArrayElement("", "USER_X", 0); known {
		t.Fatal("mutable array element became a compile-time constant")
	}
	if value, known, exact, _ := state.InitialRuntimeArrayElement("", "USER_X", 0); !known || !exact || value != 3 {
		t.Fatalf("runtime value=%d known=%v exact=%v", value, known, exact)
	}
	if value, known, exact, _ := state.InitialRuntimeArrayElement("", "COUNT", 0); !known || !exact || value != 0 {
		t.Fatalf("startup COUNT=%d known=%v exact=%v", value, known, exact)
	}
	state.WidenLoaderTarget("COUNT", map[string]int{})
	if _, _, exact, _ := state.InitialRuntimeArrayElement("", "COUNT", 0); exact {
		t.Fatal("widened COUNT recovered a startup value")
	}
}

func TestUnresolvedArrayTargetDoesNotPublishPrefixEffects(t *testing.T) {
	host := newTestHost()
	state := NewState(host)
	constants := map[string]int{}
	for _, name := range []string{"USER_X", "USER_Y"} {
		host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
		state.facts.globalValues[name] = scalarFact{known: true, exact: true}
		constants[name] = 0
	}
	_, fault, possible := state.ApplyLoaderExpressionMutation("", "(++USER_X)+(++USER_MISSING:0)+(++USER_Y)", constants)
	if fault || !possible {
		t.Fatalf("fault=%v possible=%v", fault, possible)
	}
	for _, name := range []string{"USER_X", "USER_Y"} {
		if _, known, exact, _ := state.InitialValue("", name); !known || exact {
			t.Fatalf("%s retained a definite value despite uncertain construction", name)
		}
	}
}

func TestNamedTargetSelectorFailureStopsLaterEffects(t *testing.T) {
	for _, tc := range []struct {
		index           string
		size            int
		fault, possible bool
		y               int
	}{
		{"1", 2, true, false, 0},
		{"0", 2, false, false, 1},
		{"0", 1, true, false, 0},
		{"RAND(2)", 2, false, true, 0},
	} {
		host := newTestHost()
		state := NewState(host)
		constants := map[string]int{}
		for _, name := range []string{"USER_X", "USER_Y", "USER_B"} {
			host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
			state.facts.globalValues[name] = scalarFact{known: true, exact: true}
			constants[name] = 0
		}
		host.globals["USER_A"] = model.GlobalSymbol{Name: "USER_A", Known: true, Count: 1, Dimensions: []int{tc.size}}
		state.facts.globalArrays["USER_A"] = arrayFact{zero: true}
		source := `(++USER_X)+SETVAR("USER_A:(++USER_B:` + tc.index + `)",1)+(++USER_Y)`
		_, fault, possible := state.ApplyLoaderExpressionMutation("", source, constants)
		if fault != tc.fault || possible != tc.possible {
			t.Fatalf("%s size=%d: fault=%v possible=%v", tc.index, tc.size, fault, possible)
		}
		value, known, exact, _ := state.InitialValue("", "USER_Y")
		if !known || tc.possible && exact || !tc.possible && (!exact || value != tc.y) {
			t.Fatalf("%s: Y=%d known=%v exact=%v", tc.index, value, known, exact)
		}
		if !tc.possible {
			if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
				t.Fatalf("%s: reached prefix X=%d known=%v exact=%v", tc.index, value, known, exact)
			}
		}
	}
}
