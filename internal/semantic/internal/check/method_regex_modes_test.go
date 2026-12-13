package check

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestReplaceRegexModeUsesNativeInt32Value(t *testing.T) {
	for _, test := range []struct {
		name      string
		source    string
		mode      int
		wantRegex bool
	}{
		{name: "wrapped literal mode", source: "4294967298", mode: 4294967298, wantRegex: false},
		{name: "wrapped regex mode", source: "4294967296", mode: 4294967296, wantRegex: true},
		{name: "negative wrapped literal mode", source: "-4294967294", mode: -4294967294, wantRegex: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ref := stringMethodRef("REPLACE", `"x"`, `"("`, `"y"`, "")
			ref.Arguments[3].Source = test.source
			ref.Arguments[3].Integer = test.mode
			ref.Arguments[3].IntegerKnown = true
			analyzer := Checker{}
			analyzer.checkBuiltinRegex(ref, "REPLACE")
			if got := len(analyzer.result.Candidates); (got != 0) != test.wantRegex {
				t.Fatalf("regex candidates = %d, wantRegex=%t: %#v", got, test.wantRegex, analyzer.result)
			}
		})
	}
}

func TestReplaceReferenceUsesNativeInt32Mode(t *testing.T) {
	argument := model.Argument{
		Parsed:      true,
		Actual:      model.ActualOperand{Kind: model.ActualName},
		Declared:    true,
		Declaration: model.ValueDeclaration{String: true, Constant: true, Dimensions: []int{2}},
	}
	ref := stringMethodRef("REPLACE", `"x"`, `"."`, "", "")
	ref.Arguments[2] = argument
	ref.Arguments[3].Source = "4294967297"
	ref.Arguments[3].Integer = 4294967297
	ref.Arguments[3].IntegerKnown = true
	analyzer := Checker{}
	analyzer.checkReplaceReference(ref)
	if len(analyzer.result.RuntimeChecks) != 1 || len(analyzer.result.Candidates) != 0 {
		t.Fatalf("mode-1 checks = %#v", analyzer.result)
	}
}
