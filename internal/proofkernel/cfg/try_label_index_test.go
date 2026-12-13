package cfg

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestStructuredLabelIndex(t *testing.T) {
	fold := policy.NamePolicy{Variables: policy.NameMatchFold, Functions: policy.NameMatchFold, Labels: policy.NameMatchFold, CultureSensitive: true, Configured: true}
	for _, test := range []struct {
		name                                 string
		nodes                                []Node
		target                               string
		index                                int
		found, ambiguous, declared, definite bool
	}{
		{"definite", []Node{{Label: true, Name: "OTHER"}, {Label: true, Name: "TARGET"}}, "TARGET", 1, true, false, true, true},
		{"conditional first", []Node{{Command: "PPIF"}, {Label: true, Name: "TARGET"}, {Command: "PPENDIF"}, {Label: true, Name: "TARGET"}}, "TARGET", 1, false, true, true, true},
		{"definite first", []Node{{Label: true, Name: "TARGET"}, {Command: "PPIF"}, {Label: true, Name: "TARGET"}, {Command: "PPENDIF"}}, "TARGET", 0, true, false, true, true},
		{"culture possible", []Node{{Label: true, Name: "item"}}, "İTEM", 0, false, true, true, false},
		{"unknown first", []Node{{Label: true, Name: "OTHER", LabelUncertain: true}, {Label: true, Name: "TARGET"}}, "TARGET", 0, false, true, true, true},
		{"missing", []Node{{Label: true, Name: "OTHER"}}, "TARGET", 0, false, false, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			labels := nodeLabels(test.nodes, fold)
			index, found, ambiguous := labels.tryListTarget(test.target, fold)
			if index != test.index || found != test.found || ambiguous != test.ambiguous {
				t.Fatalf("list = %d, %t, %t", index, found, ambiguous)
			}
			declared, definite := labels.declaredTryCGotoTarget(test.target, fold)
			if declared != test.declared || definite != test.definite {
				t.Fatalf("catch = %t, %t", declared, definite)
			}
		})
	}
}
