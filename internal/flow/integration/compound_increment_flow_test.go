package integration

import "testing"

func TestCompoundIncrementFlow(t *testing.T) {
	for _, tc := range []struct {
		name, setup, operation, check string
		want                          []oracleDiagnostic
	}{
		{"self postfix", "USER_N=1", "USER_N*=USER_N++", "1/(USER_N-1)", []oracleDiagnostic{{"check", "ERA146"}}},
		{"self prefix", "USER_N=2", "USER_N*=++USER_N", "1/(USER_N-6)", []oracleDiagnostic{{"check", "ERA146"}}},
		{"self shift", "USER_N=1", "USER_N<<=USER_N++", "1/(USER_N-2)", []oracleDiagnostic{{"check", "ERA146"}}},
		{"self division postfix", "USER_N=1", "USER_N/=USER_N++", "1/(USER_N-2)", []oracleDiagnostic{{"check", "ERA146"}}},
		{"self nonzero", "USER_N=2", "USER_N*=USER_N++", "1/(USER_N-3)", nil},
		{"array double", "USER_I=0", "USER_A:(USER_I++)*=2", "1/(USER_I-2)", []oracleDiagnostic{{"check", "ERA146"}}},
		{"array nonzero", "USER_I=0", "USER_A:(USER_I++)*=2", "1/(USER_I-1)", nil},
		{"array fast add", "USER_I=0", "USER_A:(USER_I++)+=2", "1/(USER_I-1)", []oracleDiagnostic{{"check", "ERA146"}}},
		{"array fast add nonzero", "USER_I=0", "USER_A:(USER_I++)+=2", "1/(USER_I-2)", nil},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				lines := []oracleLine{
					{"", "@MAIN"}, {"", "#DIM USER_A,3"}, {"", "#DIM USER_I"}, {"", "#DIM USER_N"},
					{"", "USER_A:0=4"}, {"", "USER_A:1=7"}, {"", tc.setup},
					{"", tc.operation}, {"check", "PRINTV " + tc.check}, {"", "RETURN"},
				}
				executionOracleCheck(t, lines, engine, false, false, tc.want)
			})
		}
	}
}
