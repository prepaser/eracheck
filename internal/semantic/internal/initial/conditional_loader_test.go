package initial

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConditionalLoaderMutationFrontiers(t *testing.T) {
	for _, test := range []struct {
		name, source string
		sp           model.TriState
		value        int
		exact        bool
	}{
		{"all-different", "ALLSAMES(0,1,++USER_X)", model.TriEnabled, 0, true},
		{"all-equal", "ALLSAMES(0,0,++USER_X)", model.TriEnabled, 1, true},
		{"all-unknown", "ALLSAMES(RAND(2),1,++USER_X)", model.TriEnabled, 0, false},
		{"empty", `ENCODETOUNI("",++USER_X)`, model.TriEnabled, 0, true},
		{"nonempty", `ENCODETOUNI("ab",++USER_X)`, model.TriEnabled, 1, true},
		{"sp-disabled", "GETCHARA(0,++USER_X)", model.TriDisabled, 0, true},
		{"sp-enabled", "GETCHARA(0,++USER_X)", model.TriEnabled, 1, true},
		{"sp-unknown", "GETCHARA(0,++USER_X)", model.TriUnknown, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := newTestHost()
			host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
			state := NewState(host)
			state.SetLoaderRuntime("emuera-em", test.sp)
			state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X=0"), Symbol: host.globals["USER_X"]})
			state.Resolve()
			state.ApplyLoaderExpressionMutation("", test.source, map[string]int{"USER_X": 0})
			value, known, exact, _ := state.InitialValue("", "USER_X")
			if !known || exact != test.exact || exact && value != test.value {
				t.Fatalf("value=%d known=%v exact=%v", value, known, exact)
			}
		})
	}
}

func TestLoaderColumnAddSkipsExistingColumnArguments(t *testing.T) {
	for _, test := range []struct {
		column string
		want   int
	}{{"id", 0}, {"new", 1}} {
		t.Run(test.column, func(t *testing.T) {
			host := newTestHost()
			host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
			state := NewState(host)
			state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X=0"), Symbol: host.globals["USER_X"]})
			state.Resolve()
			constants := map[string]int{"USER_X": 0}
			state.ApplyLoaderExpressionMutation("", `DT_CREATE("t")`, constants)
			state.ApplyLoaderExpressionMutation("", `DT_COLUMN_ADD("t","`+test.column+`",++USER_X)`, constants)
			value, known, exact, _ := state.InitialValue("", "USER_X")
			if !known || !exact || value != test.want {
				t.Fatalf("value=%d known=%v exact=%v", value, known, exact)
			}
		})
	}
}

func TestLoaderNamedReadsRespectEvaluationOrder(t *testing.T) {
	for _, test := range []struct {
		name, source, engine string
		want                 int
		exact                bool
	}{
		{"getter", `GETVAR("USER_A:"+TOSTR(++USER_X))`, "emuera-em", 2, true},
		{"hidden-selector", `GETVAR("USER_A:(++USER_X)")`, "emuera-em", 1, true},
		{"modern-numb", `GETNUMB("USER_"+TOSTR(++USER_X),"KEY")`, "emuera-em", 2, true},
		{"legacy-numb", `GETNUMB("USER_"+TOSTR(++USER_X),"KEY")`, "emuera-1824", 1, true},
		{"common-numb", `GETNUMB("USER_"+TOSTR(++USER_X),"KEY")`, "common", 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := newTestHost()
			for _, name := range []string{"USER_X", "USER_A", "USER_1"} {
				dimensions := []int{1}
				if name == "USER_A" {
					dimensions = []int{5}
				}
				host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: dimensions}
			}
			state := NewState(host)
			state.SetLoaderRuntime(test.engine, model.TriEnabled)
			state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X=0"), Symbol: host.globals["USER_X"]})
			state.RecordGlobal(GlobalDeclaration{Name: "USER_A", Declaration: model.ParseDeclaration("#DIM USER_A,5"), Symbol: host.globals["USER_A"]})
			state.Resolve()
			state.ApplyLoaderExpressionMutation("", test.source, map[string]int{"USER_X": 0})
			value, known, exact, _ := state.InitialValue("", "USER_X")
			if !known || exact != test.exact || exact && value != test.want {
				t.Fatalf("value=%d known=%v exact=%v", value, known, exact)
			}
		})
	}
}

func TestLoaderXMLDocumentPresence(t *testing.T) {
	state := NewState(newTestHost())
	state.ApplyLoaderExpressionMutation("", `XML_DOCUMENT(0,"<root/>")`, map[string]int{})
	if present, known := state.LoaderResourcePresence("XML_SET", "0"); !known || !present {
		t.Fatalf("valid created document: present=%v known=%v", present, known)
	}
	state.ApplyLoaderExpressionMutation("", `XML_RELEASE(0)`, map[string]int{})
	if present, known := state.LoaderResourcePresence("XML_SET", "0"); !known || present {
		t.Fatalf("released document: present=%v known=%v", present, known)
	}
}

func TestLoaderConditionalFaultStopsLaterEffects(t *testing.T) {
	for _, text := range []string{"a", "😀"} {
		t.Run(text, func(t *testing.T) {
			host := newTestHost()
			for _, name := range []string{"USER_X", "USER_Y"} {
				host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
			}
			state := NewState(host)
			for _, name := range []string{"USER_X", "USER_Y"} {
				state.RecordGlobal(GlobalDeclaration{Name: name, Declaration: model.ParseDeclaration("#DIM " + name + "=0"), Symbol: host.globals[name]})
			}
			state.Resolve()
			state.ApplyLoaderExpressionMutation("", `ENCODETOUNI("`+text+`",++USER_X)+ ++USER_Y`, map[string]int{"USER_X": 0, "USER_Y": 0})
			for name, want := range map[string]int{"USER_X": 1, "USER_Y": 0} {
				value, known, exact, _ := state.InitialValue("", name)
				if !known || !exact || value != want {
					t.Fatalf("%s = %d known=%v exact=%v", name, value, known, exact)
				}
			}
		})
	}
}

type shadowedResourceHost struct{ *testHost }

func (h shadowedResourceHost) BuiltinResolved(name string) bool { return name != "DT_COLUMN_ADD" }

func TestLoaderResourceGuardRequiresBuiltinBinding(t *testing.T) {
	host := shadowedResourceHost{newTestHost()}
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X=0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	constants := map[string]int{"USER_X": 0}
	state.ApplyLoaderExpressionMutation("", `DT_CREATE("t")`, constants)
	state.ApplyLoaderExpressionMutation("", `DT_COLUMN_ADD("t","id",++USER_X)`, constants)
	if _, known, exact, _ := state.InitialValue("", "USER_X"); known && exact {
		t.Fatal("shadowed resource method preserved an exact value")
	}
}

func TestLoaderNamedReadPreservesFactsForSystemVariable(t *testing.T) {
	for _, source := range []string{`GETVAR("RESULT")`, `GETVARS("RESULTS")`, `GETVAR("RESULT:0")`, `GETVARS("RESULTS:0")`} {
		t.Run(source, func(t *testing.T) {
			host := newTestHost()
			host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
			state := NewState(host)
			state.SetLoaderRuntime("emuera-em", model.TriEnabled)
			state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X=0"), Symbol: host.globals["USER_X"]})
			state.Resolve()
			state.ApplyLoaderExpressionMutation("", source, map[string]int{"USER_X": 0})
			if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
				t.Fatalf("unrelated initial value = %d known=%v exact=%v", value, known, exact)
			}
		})
	}
}

func TestLoaderUnknownSafeStringKeepsUnrelatedEffects(t *testing.T) {
	host := newTestHost()
	for _, name := range []string{"USER_X", "USER_Y"} {
		host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
	}
	state := NewState(host)
	state.SetLoaderRuntime("emuera-em", model.TriEnabled)
	for _, name := range []string{"USER_X", "USER_Y"} {
		state.RecordGlobal(GlobalDeclaration{Name: name, Declaration: model.ParseDeclaration("#DIM " + name + "=0"), Symbol: host.globals[name]})
	}
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `ALLSAMES(RESULTS,"x",TOSTR(++USER_X))+ ++USER_Y`, map[string]int{"USER_X": 0, "USER_Y": 0})
	if _, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact {
		t.Fatalf("conditional mutation retained exactness: known=%v exact=%v", known, exact)
	}
	if value, known, exact, _ := state.InitialValue("", "USER_Y"); !known || !exact || value != 1 {
		t.Fatalf("always-executed mutation = %d known=%v exact=%v", value, known, exact)
	}
}

func TestLoaderMultidimensionalArgumentEvaluation(t *testing.T) {
	for _, test := range []struct {
		name, source string
		want         int
	}{
		{"missing indices", `ALLSAMES(USER_A,++USER_X)`, 0},
		{"missing increment indices", `ALLSAMES(++USER_A,++USER_X)`, 0},
		{"valid indices", `ALLSAMES(USER_A:0:0,++USER_X)`, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := newTestHost()
			host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
			host.globals["USER_A"] = model.GlobalSymbol{Name: "USER_A", Known: true, Count: 1, Dimensions: []int{2, 2}}
			state := NewState(host)
			state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X=0"), Symbol: host.globals["USER_X"]})
			state.Resolve()
			state.ApplyLoaderExpressionMutation("", test.source, map[string]int{"USER_X": 0})
			value, known, exact, _ := state.InitialValue("", "USER_X")
			if !known || !exact || value != test.want {
				t.Fatalf("USER_X = %d known=%v exact=%v", value, known, exact)
			}
		})
	}
}
