package check

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestFormattedInputUnknownWhitespacePolicy(t *testing.T) {
	for _, test := range []struct {
		name, source string
		setting      model.TriState
		want         bool
	}{
		{"unknown-ascii", "{1/0}", model.TriUnknown, true},
		{"unknown-full-width", "{1/\u30000}", model.TriUnknown, false},
		{"enabled-full-width", "{1/\u30000}", model.TriEnabled, true},
		{"disabled-full-width", "{1/\u30000}", model.TriDisabled, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			runtime := model.RuntimeSettings{Engine: "emuera-em", Loaded: true, IgnoreCase: model.TriEnabled, SystemAllowFullSpace: test.setting}
			checker := New(nil, model.Config{Engine: "emuera-em"}, symbols.NewPolicy(runtime), model.LoaderFacts{Runtime: runtime}, Scope{})
			if got := checker.stringInputDivisionRisk(test.source); got != test.want {
				t.Fatalf("division risk = %v, want %v", got, test.want)
			}
		})
	}
}

func TestTimedInputChecksArgumentsBeforeReduction(t *testing.T) {
	for _, test := range []struct {
		name, engine, command, source string
		invalid                       bool
	}{
		{"missing em slot", "emuera-em", "TINPUT", `10,0,,"",1/0`, true},
		{"missing legacy slot", "emuera-1824", "TINPUT", `10,0,,"",1/0`, true},
		{"trailing comma", "emuera-em", "TINPUT", `10,0,1/0,"",0,`, false},
		{"too few before fault", "emuera-em", "TINPUT", `1/0,`, true},
		{"wrong first type", "emuera-em", "TINPUT", `"text",0,1/0`, true},
		{"wrong type after fault", "emuera-em", "TINPUT", `1/0,0,"text"`, true},
		{"unknown method", "emuera-em", "TINPUT", `10,UNKNOWN(),1/0`, true},
		{"dynamic formatted string", "emuera-em", "TINPUTS", `10,@"{1/0+UNKNOWN()}"`, true},
		{"valid string input", "emuera-em", "TINPUTS", `10,"",0,"",0,1/0`, false},
		{"em extra null", "emuera-em", "TINPUT", `10,0,0,"",0,0,,1/0`, false},
		{"legacy extra null", "emuera-1824", "TINPUT", `10,0,0,"",,1/0`, false},
		{"numeric unknown second", "emuera-em", "INPUT", `1/0,UNKNOWN()`, true},
		{"numeric unknown marker", "emuera-em", "INPUT", `1/0,0,UNKNOWN()`, true},
		{"numeric invalid modern extra", "emuera-em", "INPUT", `1/0,"text"`, true},
		{"numeric legacy unchecked extra", "emuera-1824", "INPUT", `1/0,"text"`, false},
		{"numeric modern null first", "emuera-em", "INPUT", `,1/0`, false},
		{"numeric legacy null first", "emuera-1824", "INPUT", `,1/0`, true},
		{"numeric common null first", "common", "INPUT", `,1/0`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			runtime := model.RuntimeSettings{Engine: test.engine, Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled, SystemAllowFullSpace: model.TriEnabled}
			checker := New(nil, model.Config{Engine: test.engine}, symbols.NewPolicy(runtime), model.LoaderFacts{Runtime: runtime}, Scope{})
			if got := checker.inputInvalidArguments(test.source, test.command); got != test.invalid {
				t.Fatalf("invalid=%v, want %v", got, test.invalid)
			}
		})
	}
}
