package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestSummaryOptionalParametersRequireSourceDeclaration(t *testing.T) {
	for _, test := range []struct {
		declaration   string
		ref, optional bool
	}{
		{"#DIM USER_INPUT", false, true},
		{"#DIMS USER_INPUT", false, true},
		{"#DIM REF USER_INPUT", true, false},
		{"#DIM OTHER", false, false},
		{"", false, false},
	} {
		function := SummaryFunction{
			Name: "F", Header: "@F(USER_INPUT)", Parameters: []string{"USER_INPUT"},
			Declarations: []string{test.declaration}, RefParameters: []bool{test.ref},
			ParameterDefaults: []string{""}, ParameterOptional: []bool{test.optional},
		}
		if !verifySummarySignature(function) {
			t.Fatalf("source-backed optional contract rejected: %+v", test)
		}
		function.ParameterOptional[0] = !test.optional
		if verifySummarySignature(function) {
			t.Fatalf("forged optional contract accepted: %+v", test)
		}
	}
}

func TestSummaryScalarFormalBindingRejectsIndexedAndRepeatedTargets(t *testing.T) {
	for _, header := range []string{"@F(ARG:1 = 3)", "@F(ARG = 1, ARG:0 = 3)"} {
		_, source, _ := summarySignatureHeader(header)
		parameters := summarySignatureParameters(source)
		function := SummaryFunction{
			Name: "F", Header: header, Parameters: parameters, RefParameters: make([]bool, len(parameters)),
			CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG"}}},
			ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, ClaimMayReturn: true,
		}
		fields := VerifySummaryFields([]SummaryFunction{function}, nil)["F"]
		if fields&(SummaryReturnExpression|SummaryDependencies) != 0 {
			t.Fatalf("indexed/repeated formal was flattened: %s: %b", header, fields)
		}
		if fields&SummaryMayReturn == 0 {
			t.Fatalf("unrelated control certification was lost: %s", header)
		}
	}
	for _, header := range []string{"", "@F", "@F(ARG)", "@F(ARG:0 = 3)", "@F(ARG, OTHER = 3)"} {
		if !summaryScalarParameterTargets(header) {
			t.Fatalf("scalar formal rejected: %s", header)
		}
	}
	if summaryScalarParameterTargets("@F(ARG") {
		t.Fatal("malformed signature accepted")
	}
}

func TestSummaryParameterTargetSourceGrammar(t *testing.T) {
	for _, test := range []struct{ source, want string }{
		{"ARG", "ARG:0"}, {"arg : 1", "ARG:1"}, {"ARG:01 = 4", "ARG:1"},
		{"ARGS : 0 = \"value\"", "ARGS:0"}, {"局所 : 2", "局所:2"},
		{"BAD ARG", ""}, {"123", ""}, {"ARG:-1", ""}, {"ARG:LOCAL", ""},
		{"ARG:1:2", ""}, {"ARG:1 trailing", ""}, {"ARG + 1", ""},
	} {
		if got := normalizeParameterTarget(test.source); got != test.want {
			t.Errorf("target(%q) = %q, want %q", test.source, got, test.want)
		}
	}
	if summaryParameterIndex([]string{"BAD ARG"}, "ARG:LOCAL") != -1 {
		t.Fatal("invalid targets matched through empty normalization")
	}
}

func TestCanonicalSummaryTargetLookupMatchesSourceOracle(t *testing.T) {
	for _, raw := range [][]string{
		{"ARG", "ARG:1", "ARG:2", "ARGS"}, {"局所", "局所:02"}, {"INPUT", "OTHER:3"},
	} {
		targets := normalizeParameterTargets(raw)
		for _, query := range []string{"ARG", "arg : 1", "ARG:2", "ARG:3", "ARGS", "局所 : 2", "INPUT", "OTHER:3", "ARG:LOCAL", "BAD ARG"} {
			want := -1
			normalized := normalizeParameterTarget(query)
			if normalized != "" {
				for i, target := range targets {
					if normalizeParameterTarget(target) == normalized {
						want = i
						break
					}
				}
			}
			if got := summaryParameterIndex(targets, query); got != want {
				t.Fatalf("%v lookup %q = %d, want %d", targets, query, got, want)
			}
		}
	}
}
