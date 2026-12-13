package initial

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func scalarMutationState(name string) *Engine {
	host := newTestHost()
	host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: name, Declaration: model.ParseDeclaration("#DIM " + name + " = 0"), Symbol: host.globals[name]})
	state.Resolve()
	return state
}

func TestLoaderMutationWidensNonemptyHTMLStringLinesWidth(t *testing.T) {
	state := scalarMutationState("USER_X")
	state.ApplyLoaderExpressionMutation("", `HTML_STRINGLINES("x", ++USER_X)`, map[string]int{"USER_X": 0})
	if _, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact {
		t.Fatalf("nonempty HTML_STRINGLINES width retained a single-read state: known=%v exact=%v", known, exact)
	}
}

func TestLoaderMutationInvalidatesNestedMetadataReplay(t *testing.T) {
	host := newTestHost()
	for _, name := range []string{"USER_X", "USER_VALUE"} {
		host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
	}
	state := NewState(host)
	for _, name := range []string{"USER_X", "USER_VALUE"} {
		state.RecordGlobal(GlobalDeclaration{Name: name, Declaration: model.ParseDeclaration("#DIM " + name + " = 0"), Symbol: host.globals[name]})
	}
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `GETNUM(ITEMPRICE, ERDNAME(ITEMPRICE, GETNUM(ITEMPRICE, "KEY", ++USER_X)))`, map[string]int{"USER_X": 0, "USER_VALUE": 0})
	if _, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact {
		t.Fatal("nested metadata replay retained an exact mutable state")
	}
	if value, known, exact, _ := state.InitialValue("", "USER_VALUE"); !known || !exact || value != 0 {
		t.Fatalf("nested metadata widened unrelated state: value=%d known=%v exact=%v", value, known, exact)
	}
}

func TestLoaderMutationInvalidatesNestedMetadataNamedWrite(t *testing.T) {
	state := scalarMutationState("USER_X")
	state.ApplyLoaderExpressionMutation("", `GETNUM(ITEMPRICE, ERDNAME(ITEMPRICE, GETNUM(ITEMPRICE, "KEY", SETVAR("USER_X", USER_X + 1))))`, map[string]int{"USER_X": 0})
	if _, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact {
		t.Fatal("nested metadata named write retained an exact mutable state")
	}
}
