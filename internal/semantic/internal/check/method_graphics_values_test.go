package check

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestGraphicsValueContracts(t *testing.T) {
	tests := []struct {
		name    string
		ref     model.ExpressionReference
		want    string
		noIssue bool
	}{
		{name: "gcreate lower bound", ref: graphicsValueRef("GCREATE", 0, 0, 10), want: "range 1..8192"},
		{name: "gcreate upper bound", ref: graphicsValueRef("GCREATE", 0, 8193, 10), want: "range 1..8192"},
		{name: "sprite anime dimensions", ref: graphicsValueRef("SPRITEANIMECREATE", 1, 1, 0), want: "range 1..8192"},
		{name: "dash style", ref: graphicsValueRef("GDASHSTYLE", 0, 99, 0), want: "DashStyle enum values"},
		{name: "dash cap", ref: graphicsValueRef("GDASHSTYLE", 0, 0, 1), want: "DashCap enum values"},
		{name: "dash cap triangle", ref: graphicsValueRef("GDASHSTYLE", 0, 0, 3), noIssue: true},
		{name: "rectangle size", ref: graphicsValueRef("GFILLRECTANGLE", 0, 0, 0, 0, 1), want: "nonzero signed 32-bit"},
		{name: "coordinate", ref: graphicsValueRef("GSETCOLOR", 0, 0, 4294967296, 0), want: "signed 32-bit range"},
		{name: "font size", ref: graphicsValueRef("GGETTEXTSIZE", 0, 0, 0), want: "must be positive"},
		{name: "draw g matrix", ref: graphicsMatrixRef("GDRAWG", 10, []int{4, 5}, model.ActualWholeArray, ""), want: "5x5 color matrix"},
		{name: "draw sprite matrix", ref: graphicsMatrixRef("GDRAWSPRITE", 6, []int{1, 5, 4}, model.ActualWholeArray, ""), want: "5x5 color matrix"},
		{name: "valid matrix", ref: graphicsMatrixRef("GDRAWG", 10, []int{5, 5}, model.ActualWholeArray, ""), noIssue: true},
		{name: "valid indexed matrix", ref: graphicsMatrixRef("GDRAWG", 10, []int{5, 6}, model.ActualElement, ":0:1"), noIssue: true},
		{name: "character matrix delegated", ref: graphicsMatrixRef("GDRAWG", 10, []int{5, 5}, model.ActualWholeArray, ""), noIssue: true},
		{name: "unknown coordinate", ref: graphicsValueRef("GSETCOLOR", 0, 0, 0, 0), noIssue: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			analyzer := graphicsAnalyzer()
			if test.name == "character matrix delegated" {
				test.ref.Arguments[10].Declaration.Character = true
			}
			if test.name == "unknown coordinate" {
				test.ref.Arguments[2].IntegerKnown = false
			}
			analyzer.checkGraphicsValues(test.ref, test.ref.Target)
			if test.noIssue {
				if len(analyzer.result.Candidates) != 0 {
					t.Fatalf("unexpected candidate: %#v", analyzer.result.Candidates)
				}
				return
			}
			if len(analyzer.result.Candidates) != 1 || !strings.Contains(analyzer.result.Candidates[0].Message, test.want) {
				t.Fatalf("candidates = %#v, want %q", analyzer.result.Candidates, test.want)
			}
		})
	}
}

func graphicsAnalyzer() *Checker {
	return &Checker{
		validationPhase: contracts.ValidationParse,
		names:           symbols.NewPolicy(model.RuntimeSettings{Engine: "emuera-em"}),
	}
}

func graphicsValueRef(name string, values ...int) model.ExpressionReference {
	arguments := make([]model.Argument, len(values))
	for i, value := range values {
		arguments[i] = model.Argument{Source: fmt.Sprint(value), Integer: value, IntegerKnown: true}
	}
	if name == "SPRITEANIMECREATE" {
		arguments[0] = model.Argument{Source: `"s"`, ValueKnown: true, ValueString: true}
	}
	if name == "GGETTEXTSIZE" {
		arguments[0] = model.Argument{Source: `"text"`, ValueKnown: true, ValueString: true}
		arguments[1] = model.Argument{Source: `"Arial"`, ValueKnown: true, ValueString: true}
	}
	return model.ExpressionReference{Target: name, Arguments: arguments}
}

func graphicsMatrixRef(name string, index int, dimensions []int, kind model.ActualKind, suffix string) model.ExpressionReference {
	count := 11
	if name == "GDRAWSPRITE" {
		count = 7
	}
	arguments := make([]model.Argument, count)
	for i := range arguments {
		arguments[i] = model.Argument{Source: "0", IntegerKnown: true}
	}
	if name == "GDRAWG" {
		for _, i := range []int{4, 5, 8, 9} {
			arguments[i] = model.Argument{Source: "1", Integer: 1, IntegerKnown: true}
		}
	} else {
		for _, i := range []int{4, 5} {
			arguments[i] = model.Argument{Source: "1", Integer: 1, IntegerKnown: true}
		}
	}
	arguments[index] = model.Argument{
		Source: "M" + suffix, Parsed: true, Declared: true,
		Actual:      model.ActualOperand{Kind: kind, Name: "M", Suffix: suffix, Exact: true},
		Declaration: model.ValueDeclaration{Dimensions: dimensions},
	}
	if name == "GDRAWSPRITE" {
		arguments[1] = model.Argument{Source: `"s"`, ValueKnown: true, ValueString: true}
	}
	return model.ExpressionReference{Target: name, Arguments: arguments}
}
