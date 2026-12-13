package check

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestReplaceReferenceModeChecks(t *testing.T) {
	base := []model.Argument{{Source: `"a"`}, {Source: `"a"`}, {}, {Integer: 1, IntegerKnown: true}}
	tests := []struct {
		name string
		arg  model.Argument
		mode bool
		want int
	}{
		{name: "literal mode 1", arg: model.Argument{Source: `"b"`}, mode: true, want: 1},
		{name: "const array mode 1", arg: model.Argument{Parsed: true, Actual: model.ActualOperand{Kind: model.ActualName}, Declared: true, Declaration: model.ValueDeclaration{String: true, Constant: true, Dimensions: []int{2}}}, mode: true, want: 1},
		{name: "mutable indexed array mode 1", arg: model.Argument{Parsed: true, Actual: model.ActualOperand{Kind: model.ActualElement}, Declared: true, Declaration: model.ValueDeclaration{String: true, Dimensions: []int{2}}}, mode: true, want: 0},
		{name: "unknown mode", arg: model.Argument{Source: `"b"`}, mode: false, want: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			analyzer := Checker{}
			arguments := append([]model.Argument(nil), base...)
			arguments[2] = test.arg
			arguments[3].IntegerKnown = test.mode
			ref := model.ExpressionReference{Target: "REPLACE", Arguments: arguments}
			analyzer.checkReplaceReference(ref)
			if got := len(analyzer.result.RuntimeChecks); got != test.want || len(analyzer.result.Candidates) != 0 {
				t.Fatalf("runtime diagnostics=%d, want %d: %#v", got, test.want, analyzer.result)
			}
			for _, check := range analyzer.result.RuntimeChecks {
				if check.OnConstruction {
					t.Fatal("mode-1 array reference is checked only during execution")
				}
			}
		})
	}
}
