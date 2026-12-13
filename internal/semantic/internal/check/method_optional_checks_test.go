package check

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestBuiltinOptionalContractsRecognizeWritableSystemTargets(t *testing.T) {
	for _, name := range []string{"GLOBAL", "GLOBALS", "WINDOW_TITLE"} {
		ref := stringMethodRef("VARSETEX", `"`+name+`"`, "1", "", "0", "1")
		analyzer := &Checker{config: model.Config{Engine: "emuera-em"}}
		analyzer.checkBuiltinOptionalContracts(ref, ref.Target)
		if len(analyzer.result.RuntimeChecks) != 1 || !strings.Contains(analyzer.result.RuntimeChecks[0].Candidate.Message, "cannot be omitted") {
			t.Fatalf("writable system target %s did not retain nil check: %#v", name, analyzer.result)
		}
	}
	ref := stringMethodRef("VARSETEX", `"GLOBALNAME"`, "1", "", "0", "1")
	analyzer := &Checker{config: model.Config{Engine: "emuera-em"}}
	analyzer.checkBuiltinOptionalContracts(ref, ref.Target)
	if len(analyzer.result.RuntimeChecks) != 0 {
		t.Fatalf("readonly system target retained optional check: %#v", analyzer.result)
	}
}

func TestBuiltinOptionalContractsRejectDereferencedNilSlots(t *testing.T) {
	analyzer := &Checker{config: model.Config{Engine: "emuera-em"}}
	tests := []struct {
		name         string
		ref          model.ExpressionReference
		precondition string
	}{
		{"html", stringMethodRef("HTML_STRINGLEN", `"x"`, ""), ""},
		{"text size", stringMethodRef("GGETTEXTSIZE", `"x"`, "Arial", "12", ""), "GGETTEXTSIZE"},
		{"replace", stringMethodRef("REPLACE", `"a"`, `"a"`, `"b"`, ""), ""},
		{"regex", stringMethodRef("REGEXPMATCH", `"x"`, `"x"`, ""), ""},
		{"array sort", stringMethodRef("ARRAYMSORTEX", `"USER_INDEX"`, "USER_TEXT", "1", ""), ""},
		{"cell get", stringMethodRef("DT_CELL_GET", `"db"`, "0", `"column"`, ""), "DT_CELL_GET"},
		{"cell gets", stringMethodRef("DT_CELL_GETS", `"db"`, "0", `"column"`, ""), "DT_CELL_GETS"},
		{"cell is null", stringMethodRef("DT_CELL_ISNULL", `"db"`, "0", `"column"`, ""), "DT_CELL_ISNULL"},
		{"cell set flag", stringMethodRef("DT_CELL_SET", `"db"`, "0", `"column"`, "value", ""), "DT_CELL_SET"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			before := len(analyzer.result.RuntimeChecks)
			analyzer.checkBuiltinOptionalContracts(test.ref, test.ref.Target)
			if len(analyzer.result.RuntimeChecks) != before+1 {
				t.Fatalf("checks = %#v", analyzer.result.RuntimeChecks[before:])
			}
			if got := analyzer.result.RuntimeChecks[before].PreconditionBuiltin; got != test.precondition {
				t.Fatalf("precondition = %q, want %q", got, test.precondition)
			}
		})
	}
}

func TestNamedArrayRangeKeepsUnknownBoundsUncertified(t *testing.T) {
	unknown := model.ValueDeclaration{Dimensions: []int{0}, UnknownArray: true}
	known := model.ValueDeclaration{Dimensions: []int{1}}
	for _, test := range []struct {
		name   string
		actual model.ActualOperand
		decl   model.ValueDeclaration
		want   namedActualRangeStatus
	}{
		{name: "unknown bound", actual: model.ActualOperand{Kind: model.ActualElement, Suffix: ":0", Exact: true}, decl: unknown, want: namedActualRangeUnknown},
		{name: "negative index", actual: model.ActualOperand{Kind: model.ActualElement, Suffix: ":-1", Exact: true}, decl: unknown, want: namedActualRangeInvalid},
		{name: "rank mismatch", actual: model.ActualOperand{Kind: model.ActualElement, Suffix: ":0:0", Exact: true}, decl: unknown, want: namedActualRangeInvalid},
		{name: "known in range", actual: model.ActualOperand{Kind: model.ActualElement, Suffix: ":0", Exact: true}, decl: known, want: namedActualRangeValid},
		{name: "character selector and axis", actual: model.ActualOperand{Kind: model.ActualElement, Suffix: ":0:0", Exact: true}, decl: model.ValueDeclaration{Dimensions: []int{2}, Character: true}, want: namedActualRangeUnknown},
		{name: "character axis without selector", actual: model.ActualOperand{Kind: model.ActualElement, Suffix: ":0", Exact: true}, decl: model.ValueDeclaration{Dimensions: []int{2}, Character: true}, want: namedActualRangeUnknown},
		{name: "character axis out of range", actual: model.ActualOperand{Kind: model.ActualElement, Suffix: ":0:2", Exact: true}, decl: model.ValueDeclaration{Dimensions: []int{2}, Character: true}, want: namedActualRangeInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := namedActualRange(test.actual, test.decl); got != test.want {
				t.Fatalf("namedActualRange = %d, want %d", got, test.want)
			}
		})
	}
}

func TestNamedCharacterSelectorRules(t *testing.T) {
	one := model.ValueDeclaration{Dimensions: []int{2}, Character: true}
	tests := []struct {
		name   string
		suffix string
		mode   model.TriState
		want   namedActualRangeStatus
	}{
		{"implicit axis in range", ":0", model.TriDisabled, namedActualRangeUnknown},
		{"implicit axis out of range", ":2", model.TriDisabled, namedActualRangeInvalid},
		{"missing target", ":0", model.TriEnabled, namedActualRangeInvalid},
		{"explicit target and axis", ":0:0", model.TriEnabled, namedActualRangeUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual := model.ActualOperand{Kind: model.ActualElement, Suffix: test.suffix, Exact: true}
			if got := namedCharacterRange(actual, one, test.mode); got != test.want {
				t.Fatalf("namedCharacterRange(%q, %v) = %d, want %d", test.suffix, test.mode, got, test.want)
			}
		})
	}
	two := model.ValueDeclaration{Dimensions: []int{2, 3}, Character: true}
	actual := model.ActualOperand{Kind: model.ActualElement, Suffix: ":0:0", Exact: true}
	if got := namedCharacterRange(actual, two, model.TriDisabled); got != namedActualRangeInvalid {
		t.Fatalf("partial 2D character selector = %d, want invalid", got)
	}
}
