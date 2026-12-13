package engine

import "testing"

func TestSummaryReferenceDimensionsRejectsDuplicateFormalDeclarations(t *testing.T) {
	valid := SummaryFunction{Parameters: []string{"USER_INPUT"}, RefParameters: []bool{true}, ParameterTargets: []string{"USER_INPUT:0"}, Declarations: []string{"#DIM REF USER_INPUT, 0, 0"}}
	if dimensions := summaryReferenceDimensions(valid); len(dimensions) != 1 || len(dimensions[0]) != 2 {
		t.Fatalf("valid rank-two formal = %#v", dimensions)
	}
	for name, declarations := range map[string][]string{
		"same-rank":      {"#DIM REF USER_INPUT, 0, 0", "#DIM REF USER_INPUT, 0, 0"},
		"different-rank": {"#DIM REF USER_INPUT, 0, 0", "#DIM REF USER_INPUT, 0"},
		"mixed-type":     {"#DIM REF USER_INPUT, 0, 0", "#DIMS USER_INPUT, 3, 4"},
	} {
		t.Run(name, func(t *testing.T) {
			function := SummaryFunction{
				Parameters: []string{"USER_INPUT"}, RefParameters: []bool{true},
				ParameterTargets: []string{"USER_INPUT:0"}, Declarations: declarations,
			}
			if dimensions := summaryReferenceDimensions(function); len(dimensions) != 1 || dimensions[0] != nil {
				t.Fatalf("duplicate formal declaration remained eligible: %#v", dimensions)
			}
		})
	}
}
