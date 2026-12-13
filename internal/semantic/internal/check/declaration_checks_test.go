package check

import (
	"slices"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

type declarationTestEvaluator struct {
	integers map[string]int
	strings  map[string]bool
}

func (e declarationTestEvaluator) Integer(source string) (int, bool) {
	source = strings.TrimSpace(source)
	if value, ok := e.integers[source]; ok {
		return value, true
	}
	return expr.Evaluate(source, nil, strings.ToUpper, nil)
}

func (e declarationTestEvaluator) StringType(source string) (bool, bool) {
	value, ok := e.strings[strings.TrimSpace(source)]
	return value, ok
}

func TestCheckDeclaration(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 1, Column: 1}
	tests := []struct {
		name      string
		source    string
		private   bool
		evaluator declarationTestEvaluator
		codes     []string
		valid     bool
	}{
		{"valid", "#DIM CONST VALUES,2 = 1,2", true, declarationTestEvaluator{
			integers: map[string]int{"2": 2}, strings: map[string]bool{"1": false, "2": false},
		}, nil, true},
		{"omitted dimension", "#DIM VALUES,2,,1", true, declarationTestEvaluator{}, []string{"ERA151"}, false},
		{"omitted ref dimension", "#DIM REF VALUES,,", true, declarationTestEvaluator{}, nil, true},
		{"missing size", "#LOCALSIZE", true, declarationTestEvaluator{}, []string{"ERA057"}, false},
		{"invalid modifiers", "#DIM CONST REF VALUE", true, declarationTestEvaluator{},
			[]string{"ERA170"}, false},
		{"invalid dimension", "#DIM VALUES,0", true, declarationTestEvaluator{
			integers: map[string]int{"0": 0},
		}, []string{"ERA151"}, false},
		{"unknown dimension", "#DIM VALUES,SIZE", true, declarationTestEvaluator{}, nil, true},
		{"REF literal zero", "#DIM REF VALUE,0", true, declarationTestEvaluator{}, nil, true},
		{"REF constant expression", "#DIM REF VALUE,0+1", true, declarationTestEvaluator{}, []string{"ERA170"}, false},
		{"REF parenthesized expression", "#DIM REF VALUE,(1)", true, declarationTestEvaluator{}, []string{"ERA170"}, false},
		{"REF unknown expression", "#DIM REF VALUE,SIZE", true, declarationTestEvaluator{}, nil, true},
		{"wrong initializer", "#DIMS TEXT = 1", true, declarationTestEvaluator{
			strings: map[string]bool{"1": false},
		}, []string{"ERA170"}, false},
		{"single trailing initializer comma", "#DIM VALUES,2 = 1,", true, declarationTestEvaluator{
			integers: map[string]int{"2": 2}, strings: map[string]bool{"1": false},
		}, nil, true},
		{"double trailing initializer comma", "#DIM VALUES,3 = 1,,", true, declarationTestEvaluator{
			integers: map[string]int{"3": 3}, strings: map[string]bool{"1": false},
		}, []string{"ERA170"}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			issues, valid := CheckDeclaration(at, model.ParseDeclaration(test.source), test.private, test.evaluator)
			codes := make([]string, len(issues))
			for i, issue := range issues {
				codes[i] = issue.Code
			}
			if !slices.Equal(codes, test.codes) || valid != test.valid {
				t.Fatalf("codes=%v valid=%v, want %v %v", codes, valid, test.codes, test.valid)
			}
		})
	}
}

func TestCheckDeclarationKeepsNonSyntaxWhitespaceInNames(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 1, Column: 1}
	issues, valid := CheckDeclaration(at, model.ParseDeclaration("#DIM \u00a0A"), true, declarationTestEvaluator{})
	if len(issues) != 0 || !valid {
		t.Fatalf("NBSP variable rejected: issues=%v valid=%v", issues, valid)
	}
}
