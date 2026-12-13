package engine

import "testing"

func TestRiskGuardPlainAndCasePureFormBoundaries(t *testing.T) {
	function := normalCompletionFunction("PURE", nil, []string{"#FUNCTIONS", `RETURNF ARG ? "one" # "zero"`})
	function.Header, function.Parameters, function.ParameterTargets = "@PURE(ARG)", []string{"ARG"}, []string{"ARG"}
	function.RefParameters = []bool{false}
	function.ParameterDefaults, function.ParameterOptional = []string{""}, []bool{true}
	function.ReturnDirective, function.StringReturn = "#FUNCTIONS", true
	if !summarySourcePlainPureReturn(function) {
		t.Fatal("plain pure return was rejected")
	}
	function.CFG.Nodes[1].Source = `RETURNF (ARG / 1) ? "one" # "zero"`
	if summarySourcePlainPureReturn(function) {
		t.Fatal("division return was treated as a pure form")
	}
}
