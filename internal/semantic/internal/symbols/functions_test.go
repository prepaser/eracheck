package symbols

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFunctionContexts(t *testing.T) {
	for _, name := range []string{"EVENTFIRST", "eventload"} {
		if !IsEventFunction(name) || !IsSystemFunction(name) {
			t.Fatalf("%q was not recognized as an event/system function", name)
		}
	}
	for _, name := range []string{"COM0", "COM_ABLE12", "ABLUP3", "SYSTEM_TITLE"} {
		if !IsSystemFunction(name) {
			t.Fatalf("%q was not recognized as a system function", name)
		}
	}
	if IsSystemFunction("COM_NAME") || IsEventFunction("EVENTUAL") {
		t.Fatal("ordinary function was recognized as a runtime function")
	}
}

func TestEventModifierContracts(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 2, Column: 1}
	function := model.FunctionContext{Name: "EVENTFIRST"}
	state, issues := CheckEventModifier(at, function, model.EventModifiers{}, "#PRI")
	if len(issues) != 0 || !state.Priority {
		t.Fatalf("#PRI result = %#v, %#v", state, issues)
	}
	state, issues = CheckEventModifier(at, function, state, "#LATER")
	if len(issues) != 1 || !state.Later || !strings.Contains(issues[0].Message, "both specified") {
		t.Fatalf("#LATER result = %#v, %#v", state, issues)
	}
	state, issues = CheckEventModifier(at, function, state, "#ONLY")
	if len(issues) != 2 || !state.Only || state.Later || state.Priority {
		t.Fatalf("#ONLY result = %#v, %#v", state, issues)
	}
	_, issues = CheckEventModifier(at, model.FunctionContext{Name: "F"}, model.EventModifiers{}, "#SINGLE")
	if len(issues) != 1 || !strings.Contains(issues[0].Message, "only valid") {
		t.Fatalf("ordinary function issues = %#v", issues)
	}
}
