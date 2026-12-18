package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestStringRepeatAssignmentRuntimeFailure(t *testing.T) {
	for _, tc := range []struct {
		name, declarations, setup, assignment string
		want                                  bool
	}{
		{"negative", "#DIMS USER_S", "", "USER_S *= -1", true},
		{"upper bound", "#DIMS USER_S", "", "USER_S *= 10000", true},
		{"known variable", "#DIMS USER_S\n#DIM USER_N", "USER_N=-2", "USER_S *= USER_N", true},
		{"array element", "#DIMS USER_S,3", "", "USER_S:1 *= -1", true},
		{"zero", "#DIMS USER_S", "", "USER_S *= 0", false},
		{"last allowed", "#DIMS USER_S", "", "USER_S *= 9999", false},
		{"numeric target", "#DIM USER_S", "", "USER_S *= -1", false},
		{"unknown count", "#DIMS USER_S", "", "USER_S *= ARG", false},
		{"partially invalid interval", "#DIMS USER_S\n#DIM USER_N", "IF ARG\nUSER_N=-1\nELSE\nUSER_N=1\nENDIF", "USER_S *= USER_N", false},
		{"invalid interval", "#DIMS USER_S\n#DIM USER_N", "IF ARG\nUSER_N=-2\nELSE\nUSER_N=-1\nENDIF", "USER_S *= USER_N", true},
		{"failing rhs", "#DIMS USER_S\n#DIM USER_Z", "USER_Z=0", "USER_S *= 1/USER_Z", false},
		{"unreachable", "#DIMS USER_S", "RETURN", "USER_S *= -1", false},
		{"skipped", "#DIMS USER_S", "SIF 0", "USER_S *= -1", false},
		{"out of bounds", "#DIMS USER_S,3", "", "USER_S:4 *= -1", false},
		{"uncertain index", "#DIMS USER_S,3", "", "USER_S:ARG *= -1", false},
		{"mutating index", "#DIMS USER_S,3\n#DIM USER_I", "USER_I=0", "USER_S:USER_I++ *= -1", false},
		{"mutating count", "#DIMS USER_S\n#DIM USER_N", "USER_N=0", "USER_S *= --USER_N", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				source := "@MAIN\n" + tc.declarations + "\n"
				if tc.setup != "" {
					source += tc.setup + "\n"
				}
				line := strings.Count(source, "\n") + 1
				source += tc.assignment + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full", Proofs: true})
				found := false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Line == line && diagnostic.Code == "ERA156" && strings.Contains(diagnostic.Message, "repetition count") {
						found = true
					}
				}
				if found != tc.want {
					t.Fatalf("repeat failure = %t, want %t for %s\ndiagnostics: %+v", found, tc.want, tc.assignment, result.Diagnostics)
				}
			})
		}
	}
}

func TestStringRepeatFailureStopsFollowingEvaluation(t *testing.T) {
	for _, tc := range []struct {
		count string
		want  []oracleDiagnostic
	}{
		{"-1", []oracleDiagnostic{{"repeat", "ERA156"}}},
		{"10000", []oracleDiagnostic{{"repeat", "ERA156"}}},
		{"3", []oracleDiagnostic{{"after", "ERA146"}}},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.count, func(t *testing.T) {
				lines := []oracleLine{
					{"", "@MAIN"}, {"", "#DIMS USER_S"}, {"", "#DIM USER_Z"},
					{"", "USER_Z=0"}, {"repeat", "USER_S *= " + tc.count},
					{"after", "PRINTV 1/USER_Z"}, {"", "RETURN"},
				}
				executionOracleCheck(t, lines, engine, false, false, tc.want)
			})
		}
	}
}
