package initial

import (
	"strconv"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

type namedReadTestHost struct {
	*testHost
	certain bool
}

func (h *namedReadTestHost) BuiltinResolved(name string) bool {
	return name == "GETVAR" || name == "GETVARS" || name == "MAP_CREATE" || name == "MAP_RELEASE"
}

func (h *namedReadTestHost) NamedVariableCertain(string, string) bool { return h.certain }

func TestNamedReadSelectorReplayAndInvalidTargets(t *testing.T) {
	for _, test := range []struct {
		name, source string
		status       namedReadStatus
		value        int
		exact, fault bool
	}{
		{"valid", `GETVAR("USER_A:(++USER_X)")`, namedReadValid, 1, true, false},
		{"wrong-type", `GETVAR("USER_S:(++USER_X)")`, namedReadInvalid, 0, true, true},
		{"wrong-rank", `GETVAR("USER_A:(++USER_X):0")`, namedReadInvalid, 0, true, true},
		{"unknown-target", `GETVAR("USER_UNKNOWN:(++USER_X)")`, namedReadUnknown, 0, false, false},
		{"dynamic-target", `GETVAR(USER_NAME)`, namedReadUnknown, 0, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := newTestHost()
			host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
			host.globals["USER_A"] = model.GlobalSymbol{Name: "USER_A", Known: true, Count: 1, Dimensions: []int{5}}
			host.globals["USER_S"] = model.GlobalSymbol{Name: "USER_S", Known: true, Count: 1, Dimensions: []int{5}, String: true}
			state := NewState(host)
			state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X=0"), Symbol: host.globals["USER_X"]})
			state.Resolve()
			store, id, ok := state.cachedExpression(test.source)
			if !ok {
				t.Fatalf("cannot parse %s", test.source)
			}
			node, _ := store.Node(id)
			global, scoped := map[string]int{"USER_X": 0}, map[string]int{"USER_X": 0}
			status, fault := state.replayLoaderNamedRead("", "GETVAR", store, store.Args(node), global, scoped)
			value, known, exact, _ := state.InitialValue("", "USER_X")
			if status != test.status || fault != test.fault || !known || exact != test.exact || exact && value != test.value {
				t.Fatalf("status=%v fault=%v value=%v known=%v exact=%v", status, fault, value, known, exact)
			}
		})
	}
}

func TestNestedNamedReadEffectLimitWidensAndRestoresDepth(t *testing.T) {
	state := NewState(newTestHost())
	target := "USER_A:(++USER_X)"
	for range 4 {
		target = "USER_A:(GETVAR(" + strconv.Quote(target) + "))"
	}
	store, id, ok := state.cachedExpression("GETVAR(" + strconv.Quote(target) + ")")
	if !ok {
		t.Fatal("cannot parse nested named read")
	}
	state.namedReadDepth = 30
	_, all, resources := state.loaderNamedReadEffects("", store, id)
	if !all || !resources || state.namedReadDepth != 30 {
		t.Fatalf("all=%v resources=%v depth=%d", all, resources, state.namedReadDepth)
	}
}

func TestNamedReadEffectBudgetIsPerTraversal(t *testing.T) {
	state := NewState(newTestHost())
	source := `GETVAR("USER_A:(` + strings.Repeat("1+", 130) + `0)")`
	store, id, ok := state.cachedExpression(source)
	if !ok {
		t.Fatal("cannot parse long named selector")
	}
	_, all, resources := state.loaderNamedReadEffects("", store, id)
	if !all || !resources {
		t.Fatalf("budget exhaustion all=%v resources=%v", all, resources)
	}
	store, id, ok = state.cachedExpression(`GETVAR("USER_A:(++USER_X)")`)
	if !ok {
		t.Fatal("cannot parse short named selector")
	}
	targets, all, resources := state.loaderNamedReadEffects("", store, id)
	if !targets["USER_X"] || all || resources {
		t.Fatalf("next traversal targets=%#v all=%v resources=%v", targets, all, resources)
	}
}

func TestNamedReadUncertainTargetAndOpaqueSelectorWiden(t *testing.T) {
	for _, test := range []struct {
		name, source string
		certain      bool
	}{
		{"conditional-target", `GETVAR("USER_A:(++USER_X)")`, false},
		{"opaque-call", `GETVAR("USER_A:(USER_F())")`, true},
		{"unknown-syntax-policy", `GETVAR("USER_A:(　++USER_X)")`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := &namedReadTestHost{testHost: newTestHost(), certain: test.certain}
			host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
			host.globals["USER_A"] = model.GlobalSymbol{Name: "USER_A", Known: true, Count: 1, Dimensions: []int{5}}
			state := NewState(host)
			state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X=0"), Symbol: host.globals["USER_X"]})
			state.Resolve()
			store, id, ok := state.cachedExpression(test.source)
			if !ok {
				t.Fatalf("cannot parse %s", test.source)
			}
			node, _ := store.Node(id)
			global, scoped := map[string]int{"USER_X": 0}, map[string]int{"USER_X": 0}
			status, fault := state.replayLoaderNamedRead("", "GETVAR", store, store.Args(node), global, scoped)
			_, known, exact, _ := state.InitialValue("", "USER_X")
			if status != namedReadUnknown || fault || !known || exact {
				t.Fatalf("status=%v fault=%v known=%v exact=%v", status, fault, known, exact)
			}
		})
	}
}

func TestNamedReadSkipsOpaqueCallInKnownUnselectedBranch(t *testing.T) {
	host := &namedReadTestHost{testHost: newTestHost(), certain: true}
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_A"] = model.GlobalSymbol{Name: "USER_A", Known: true, Count: 1, Dimensions: []int{5}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X=0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	store, id, ok := state.cachedExpression(`GETVAR("USER_A:(0 ? USER_F() # ++USER_X)")`)
	if !ok {
		t.Fatal("cannot parse named selector")
	}
	node, _ := store.Node(id)
	status, fault := state.replayLoaderNamedRead("", "GETVAR", store, store.Args(node), map[string]int{"USER_X": 0}, map[string]int{"USER_X": 0})
	value, known, exact, _ := state.InitialValue("", "USER_X")
	if status != namedReadValid || fault || !known || !exact || value != 1 {
		t.Fatalf("status=%v fault=%v value=%d known=%v exact=%v", status, fault, value, known, exact)
	}
}

func TestNamedReadSelectorEffectCollection(t *testing.T) {
	state := NewState(newTestHost())
	for _, test := range []struct {
		name, source   string
		wantX          bool
		all, resources bool
	}{
		{"increment", `GETVAR("USER_A:(++USER_X)")`, true, false, false},
		{"fixed", `GETVAR("USER_A:1")`, false, false, false},
		{"resource", `GETVAR("USER_A:(MAP_RELEASE(\"m\"))")`, false, false, true},
		{"dynamic", `GETVAR(USER_NAME)`, false, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, id, ok := state.cachedExpression(test.source)
			if !ok {
				t.Fatalf("cannot parse %s", test.source)
			}
			targets, all, resources := state.loaderNamedReadEffects("", store, id)
			if targets["USER_X"] != test.wantX || targets["USER_A"] || all != test.all || resources != test.resources {
				t.Fatalf("targets=%#v all=%v resources=%v", targets, all, resources)
			}
		})
	}
}

func TestNamedReadOutOfBoundsPreservesSelectorEffect(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_A"] = model.GlobalSymbol{Name: "USER_A", Known: true, Count: 1, Dimensions: []int{5}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X=4"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	store, id, ok := state.cachedExpression(`GETVAR("USER_A:(++USER_X)")`)
	if !ok {
		t.Fatal("cannot parse named read")
	}
	node, _ := store.Node(id)
	global, scoped := map[string]int{"USER_X": 4}, map[string]int{"USER_X": 4}
	status, fault := state.replayLoaderNamedRead("", "GETVAR", store, store.Args(node), global, scoped)
	value, known, exact, _ := state.InitialValue("", "USER_X")
	if status != namedReadInvalid || !fault || !known || !exact || value != 5 {
		t.Fatalf("status=%v fault=%v value=%d known=%v exact=%v", status, fault, value, known, exact)
	}
}

func TestNamedReadReplaysResourceSelector(t *testing.T) {
	for _, name := range []string{"MAP_CREATE", "MAP_RELEASE"} {
		t.Run(name, func(t *testing.T) {
			host := newTestHost()
			host.globals["USER_A"] = model.GlobalSymbol{Name: "USER_A", Known: true, Count: 1, Dimensions: []int{5}}
			state := NewState(host)
			if name == "MAP_RELEASE" {
				state.ApplyLoaderExpressionMutation("", `MAP_CREATE("m")`, map[string]int{})
			}
			source := `GETVAR("USER_A:(` + name + `(\"m\"))")`
			store, id, ok := state.cachedExpression(source)
			if !ok {
				t.Fatalf("cannot parse %s", source)
			}
			node, _ := store.Node(id)
			status, fault := state.replayLoaderNamedRead("", "GETVAR", store, store.Args(node), map[string]int{}, map[string]int{})
			present, known := state.LoaderResourcePresence("MAP_HAS", "m")
			if status != namedReadValid || fault || !known || present != (name == "MAP_CREATE") {
				t.Fatalf("status=%v fault=%v present=%v known=%v", status, fault, present, known)
			}
		})
	}
}
