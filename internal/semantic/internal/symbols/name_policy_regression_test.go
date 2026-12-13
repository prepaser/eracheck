package symbols

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestNamePolicyMatchesRuntimeDefaults(t *testing.T) {
	p := NewPolicy(model.RuntimeSettings{})
	if got := p.Variable(" f "); got != "F" {
		t.Fatalf("default variable key = %q", got)
	}
	if got := p.Function(" f "); got != "F" {
		t.Fatalf("default function key = %q", got)
	}
}

func TestNamePolicyPreservesCaseSensitiveVariables(t *testing.T) {
	p := NewPolicy(model.RuntimeSettings{IgnoreCase: model.TriDisabled})
	if got := p.Variable("F"); got != "F" {
		t.Fatalf("variable key = %q", got)
	}
	if got := p.Variable("f"); got != "f" {
		t.Fatalf("variable key = %q", got)
	}
	if p.Variable("F") == p.Variable("f") {
		t.Fatal("case-sensitive variable keys collided")
	}
	if got := p.Function("X"); got != "X" {
		t.Fatalf("function key = %q", got)
	}
}

func TestNamePolicySupportsFunctionOnlyCaseSensitivity(t *testing.T) {
	p := NewPolicy(model.RuntimeSettings{
		IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriEnabled,
	})
	if got := p.Variable("f"); got != "F" {
		t.Fatalf("variable key = %q", got)
	}
	if got := p.Function("f"); got != "f" {
		t.Fatalf("function key = %q", got)
	}
}

func TestCommonNamePolicyUsesFoldedDefaultFunctions(t *testing.T) {
	p := NewPolicy(model.RuntimeSettings{
		Engine: "common", Loaded: true, IgnoreCase: model.TriEnabled,
		CompatiFunctionNoignoreCase: model.TriDisabled,
	})
	if !p.FunctionKnown() || p.Function("abs") != "ABS" {
		t.Fatalf("common default function policy = known:%v key:%q", p.FunctionKnown(), p.Function("abs"))
	}
}

func TestCommonNamePolicyKeepsDivergentUnicodeNamesUnmerged(t *testing.T) {
	p := NewPolicy(model.RuntimeSettings{
		Engine: "common", Loaded: true, IgnoreCase: model.TriEnabled,
		CompatiFunctionNoignoreCase: model.TriDisabled,
	})
	if p.Variable("ASCII") != p.Variable("ascii") {
		t.Fatal("common policy lost ASCII folding")
	}
	if p.Variable("XS") == p.Variable("Xſ") || p.Variable("XI") == p.Variable("Xı") {
		t.Fatal("common policy merged divergent Unicode names")
	}
}

func TestNamePolicyDoesNotAssumeUnknownLoadedSettings(t *testing.T) {
	p := NewPolicy(model.RuntimeSettings{Loaded: true})
	if p.VariableKnown() || p.FunctionKnown() {
		t.Fatal("unknown loaded settings were treated as known")
	}
	if got := p.Variable("F"); got != "F" {
		t.Fatalf("unknown variable key = %q", got)
	}
	if got := p.Function("F"); got != "F" {
		t.Fatalf("unknown function key = %q", got)
	}
}

func TestEventNamesFollowRuntimeEngine(t *testing.T) {
	settings := model.RuntimeSettings{Engine: "emuera-em", Loaded: true, IgnoreCase: model.TriEnabled}
	if NewPolicy(settings).EventFunction("eventfirst") {
		t.Fatal("modern EM treated lowercase event label as reserved")
	}
	settings.Engine = "emuera-1824"
	if !NewPolicy(settings).EventFunction("eventfirst") {
		t.Fatal("legacy event label did not follow variable case policy")
	}
	settings.IgnoreCase = model.TriDisabled
	if NewPolicy(settings).EventFunction("eventfirst") {
		t.Fatal("exact event label was folded")
	}
}

func TestCommonEventClassificationLeavesDivergentSpellingUnknown(t *testing.T) {
	p := NewPolicy(model.RuntimeSettings{
		Engine: "common", Loaded: true, IgnoreCase: model.TriEnabled,
		CompatiFunctionNoignoreCase: model.TriDisabled,
	})
	if p.EventFunctionKnown("eventfirst") || p.EventFunction("eventfirst") {
		t.Fatal("common policy asserted a divergent lowercase event")
	}
	if !p.EventFunctionKnown("EVENTFIRST") || !p.EventFunction("EVENTFIRST") {
		t.Fatal("common policy did not recognize shared uppercase event")
	}
	if !p.EventFunctionKnown("ordinary") || p.EventFunction("ordinary") {
		t.Fatal("common policy left an ordinary function unknown")
	}
}
