package symbols

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

const (
	laterDirective  = "#LATER"
	singleDirective = "#SINGLE"
)

func IsEventFunction(name string) bool    { return contracts.EventFunction(name) }
func IsSystemFunction(name string) bool   { return contracts.SystemFunction(name) }
func IsEventModifier(command string) bool { return contracts.EventModifier(command) }

func CheckEventModifier(at model.Location, function model.FunctionContext, state model.EventModifiers, command string) (model.EventModifiers, []model.DiagnosticCandidate) {
	return checkEventModifier(at, function, state, command, IsEventFunction(function.Name))
}
func CheckEventModifierForRuntime(at model.Location, function model.FunctionContext, state model.EventModifiers, command string, eventFunction bool) (model.EventModifiers, []model.DiagnosticCandidate) {
	return checkEventModifier(at, function, state, command, eventFunction)
}
func checkEventModifier(at model.Location, function model.FunctionContext, state model.EventModifiers, command string, eventFunction bool) (model.EventModifiers, []model.DiagnosticCandidate) {
	issue := func(message string) []model.DiagnosticCandidate {
		return []model.DiagnosticCandidate{{At: at, Code: "ERA181", Message: message}}
	}
	if function.Expression || !eventFunction {
		return state, issue(command + " is only valid on an event function")
	}
	if eventModifierSet(state, command) {
		return state, issue("duplicate " + command + " event modifier")
	}
	if state.Only {
		return state, issue(command + " cannot be combined with #ONLY")
	}
	if command == "#ONLY" {
		var issues []model.DiagnosticCandidate
		for _, modifier := range ActiveEventModifiers(state) {
			issues = append(issues, model.DiagnosticCandidate{At: at, Code: "ERA181", Message: "#ONLY overrides " + modifier})
		}
		return model.EventModifiers{Only: true}, issues
	}
	var issues []model.DiagnosticCandidate
	if command == laterDirective && state.Priority || command == "#PRI" && state.Later {
		issues = issue("#PRI and #LATER are both specified")
	}
	switch command {
	case singleDirective:
		state.Single = true
	case laterDirective:
		state.Later = true
	case "#PRI":
		state.Priority = true
	default:
		panic(fmt.Sprintf("unknown event modifier %q", command))
	}
	return state, issues
}
func ActiveEventModifiers(state model.EventModifiers) []string {
	var modifiers []string
	for _, modifier := range []struct {
		name string
		set  bool
	}{{singleDirective, state.Single}, {laterDirective, state.Later}, {"#PRI", state.Priority}, {"#ONLY", state.Only}} {
		if modifier.set {
			modifiers = append(modifiers, modifier.name)
		}
	}
	return modifiers
}
func eventModifierSet(state model.EventModifiers, command string) bool {
	switch command {
	case singleDirective:
		return state.Single
	case laterDirective:
		return state.Later
	case "#PRI":
		return state.Priority
	case "#ONLY":
		return state.Only
	}
	return false
}
