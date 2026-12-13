package analyzer

import (
	"fmt"
	"strings"
	"testing"
)

func TestNestedPreprocessorBranchesFollowNativeActivity(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, debug := range []bool{false, true} {
			outer, active := "IF_DEBUG", "IF_NDEBUG"
			if debug {
				outer, active = active, outer
			}
			for _, branch := range []string{"if", "else", "elseif"} {
				for _, selected := range []int{0, 1} {
					name := fmt.Sprintf("%s/debug=%t/%s/value=%d", engine, debug, branch, selected)
					t.Run(name, func(t *testing.T) {
						inner := "[" + active + "]\n"
						switch branch {
						case "else":
							inner = "[" + outer + "]\nUSER_X=3\n[ELSE]\n"
						case "elseif":
							inner = "[" + outer + "]\nUSER_X=3\n[ELSEIF FEATURE]\n"
						}
						source := fmt.Sprintf("@SYSTEM_TITLE\n#DIM USER_X\nUSER_X=%d\n[%s]\n%sUSER_X=%d\n[ENDIF]\n[ENDIF]\nPRINTV 1/USER_X\nQUIT\n", 1-selected, outer, inner, selected)
						result := analyzeFixture(t, map[string]string{"global.erh": "#DEFINE FEATURE 1\n", "main.erb": source}, Options{
							Engine: engine, Debug: debug, DebugSet: true, Defines: map[string]bool{"FEATURE": true}, Proofs: true,
						})
						found := false
						for _, diagnostic := range result.Diagnostics {
							if diagnostic.Code == "ERA146" {
								found = true
							} else if diagnostic.Severity == Error {
								t.Fatalf("unexpected error: %+v", result.Diagnostics)
							}
						}
						if found != (selected == 0) {
							t.Fatalf("zero division=%t, selected=%d: %+v", found, selected, result.Diagnostics)
						}
					})
				}
			}
		}
	}
}

func TestUnknownParentDoesNotMakeOverridingMutationExact(t *testing.T) {
	source := "@MAIN\n#DIM USER_X\nUSER_X=0\n[IF FLAG]\nUSER_X=1\n[IF_NDEBUG]\nUSER_X=1-USER_X\n[ENDIF]\n[ENDIF]\nPRINTV 1/USER_X\nRETURN\n"
	result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em", Proofs: true})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("conditional source published a definite divisor: %+v", result.Diagnostics)
		}
	}
}

func TestUnknownParentCanReachOverridingNestedBranch(t *testing.T) {
	source := "@MAIN\n#DIM USER_X\nUSER_X=0\n[IF FLAG]\nRETURN\n[IF_NDEBUG]\nUSER_X=1\n[ENDIF]\n[ENDIF]\nPRINTV 1/USER_X\nRETURN\n"
	result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em", Proofs: true})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("nested override was skipped on the outer false path: %+v", result.Diagnostics)
		}
	}
}

func TestNestedOverrideCanTerminateEveryParentPath(t *testing.T) {
	source := "@MAIN\n[IF FLAG]\n[IF_NDEBUG]\nRETURN\n[ENDIF]\n[ENDIF]\nPRINTV 1/0\nRETURN\n"
	result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em", Proofs: true})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("nested return was skipped on the outer false path: %+v", result.Diagnostics)
		}
	}
}

func TestNestedOverrideUncertaintyEndsAtNextFunction(t *testing.T) {
	source := "@MAIN\n[IF FLAG]\n[IF_NDEBUG]\nRETURN\n[ENDIF]\n[ENDIF]\nPRINTV 1/0\nRETURN\n@OTHER\nPRINTV 1/0\nRETURN\n"
	result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em", Proofs: true})
	found := false
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" && diagnostic.Line == 7 {
			t.Fatalf("nested return was skipped: %+v", result.Diagnostics)
		}
		found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 10
	}
	if !found {
		t.Fatalf("subsequent function was marked uncertain: %+v", result.Diagnostics)
	}
}

func TestEmptyNestedConditionDoesNotObscureFollowingStatements(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, source := range []string{
			"@MAIN\n#DIM USER_N\n[IF FLAG]\n[IF_NDEBUG]\n[ENDIF]\n[ENDIF]\nSKIPDISP 0\nUSER_N=0\nPRINTV 1/USER_N\nRETURN\n",
			"@MAIN\n#DIM USER_N\n[IF FLAG]\n[IF OTHER]\n[ENDIF]\n[ENDIF]\nSKIPDISP 0\nUSER_N=0\nPRINTV 1/USER_N\nRETURN\n",
		} {
			result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: engine, Proofs: true})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 9
			}
			if !found {
				t.Fatalf("%s: following zero divisor missing: %+v", engine, result.Diagnostics)
			}
		}
	}
}

func TestRestoredPreprocessorBranchKeepsItsOriginalChoice(t *testing.T) {
	source := "@MAIN\n[IF FLAG]\nRETURN\n[IF_NDEBUG]\nPRINTL inside\n[ENDIF]\n[ELSE]\nRETURN\n[ENDIF]\nPRINTV 1/0\nRETURN\n"
	result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em", Proofs: true})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" && diagnostic.Line == 10 {
			t.Fatalf("restored branch lost its original condition: %+v", result.Diagnostics)
		}
	}
}

func TestGuardedJoinKeepsFirstFailure(t *testing.T) {
	for _, test := range []struct {
		outer, child string
		want         int
	}{
		{"", "USER_K=0", 12},
		{"USER_K=1", "USER_K=0", 12},
		{"USER_K=0", "USER_K=1", 13},
		{"USER_K=1", "RETURN", 0},
	} {
		t.Run(test.outer+"/"+test.child, func(t *testing.T) {
			source := fmt.Sprintf("@MAIN\n#DIM USER_K\n#DIM USER_N\n[IF FLAG]\n%s\n[IF_NDEBUG]\n%s\n[ENDIF]\n[ENDIF]\nSKIPDISP 0\nUSER_N=0\nPRINTV 1/USER_K\nPRINTV 1/USER_N\nRETURN\n", test.outer, test.child)
			for _, defines := range []map[string]bool{nil, {}, {"FLAG": true}} {
				result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em", Defines: defines, Proofs: true, World: "closed", AnalysisLevel: "full"})
				got := 0
				for _, d := range result.Diagnostics {
					if d.Code == "ERA146" {
						if got != 0 {
							t.Fatalf("multiple failures: %+v", result.Diagnostics)
						}
						got = d.Line
					}
				}
				if got != test.want {
					t.Fatalf("defines=%#v: first failure at %d, want %d: %+v", defines, got, test.want, result.Diagnostics)
				}
			}
		})
	}
}

func TestGuardedRegionsPreserveDefiniteChildWrites(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, separator := range []string{"", "USER_N=4\n"} {
			source := "@MAIN\n#DIM USER_K\n#DIM USER_N\n#DIM USER_M\nUSER_K=1\n[IF FLAG]\n[IF_NDEBUG]\nUSER_K=0\n[ENDIF]\nUSER_N=1\n[ENDIF]\n" + separator + "[IF FEATURE]\n[IF_NDEBUG]\nUSER_M=1\n[ENDIF]\nUSER_M=2\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_K\nRETURN\n"
			for _, defines := range []map[string]bool{nil, {}, {"FLAG": true}, {"FEATURE": true}, {"FLAG": true, "FEATURE": true}} {
				result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full", Defines: defines, Proofs: true})
				found := false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" {
						if found {
							t.Fatalf("%s: duplicate zero divisor: %+v", engine, result.Diagnostics)
						}
						found = true
					}
				}
				if !found {
					t.Fatalf("%s defines=%v: missing child write: %+v", engine, defines, result.Diagnostics)
				}
			}
		}
	}
}

func TestGuardedResumedWriteRemainsConditional(t *testing.T) {
	source := "@MAIN\n#DIM USER_K\nUSER_K=1\n[IF FLAG]\n[IF_NDEBUG]\nUSER_K=0\n[ENDIF]\nUSER_K=1\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_K\nRETURN\n"
	result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("conditional resumed write was made definite: %+v", result.Diagnostics)
		}
	}
}

func TestGuardedConsecutiveWritesShareOneBranch(t *testing.T) {
	source := "@MAIN\n#DIM USER_K\n#DIM USER_M\n#DIM USER_Z\nUSER_K=0\n[IF FLAG]\n[IF_NDEBUG]\nUSER_M=1\n[ENDIF]\nUSER_K=1\nUSER_K=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_K\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, defines := range []map[string]bool{nil, {}, {"FLAG": true}} {
			result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full", Defines: defines, Proofs: true})
			var lines []int
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					lines = append(lines, diagnostic.Line)
				}
			}
			if len(lines) != 1 || lines[0] != 14 {
				t.Fatalf("%s defines=%v: first failure = %v: %+v", engine, defines, lines, result.Diagnostics)
			}
		}
	}
}

func TestGuardedIdenticalBranchesJoin(t *testing.T) {
	for _, tc := range []struct {
		name, region string
		wantZero     bool
	}{
		{"child", "[IF FLAG]\n[IF OTHER]\nUSER_K=0\n[ELSE]\nUSER_K=0\n[ENDIF]\n[ENDIF]\n", true},
		{"parent", "[IF FLAG]\nUSER_K=0\n[IF_NDEBUG]\nUSER_M=1\n[ENDIF]\n[ELSE]\nUSER_K=0\n[ENDIF]\n", true},
		{"intervening write", "[IF FLAG]\nUSER_K=0\n[IF_NDEBUG]\nUSER_K=1\n[ENDIF]\n[ELSE]\nUSER_K=0\n[ENDIF]\n", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_K\n#DIM USER_M\nUSER_K=1\n" + tc.region + "SKIPDISP 0\nPRINTV 1/USER_K\nRETURN\n"
				result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == "ERA146"
				}
				if found != tc.wantZero {
					t.Fatalf("zero divisor = %t, want %t: %+v", found, tc.wantZero, result.Diagnostics)
				}
			})
		}
	}
}

func TestGuardedIdenticalReturnsTerminate(t *testing.T) {
	source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\n[IF FLAG]\n[IF OTHER]\nRETURN\n[ELSE]\nRETURN\n[ENDIF]\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
	result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("unreachable sentinel reported: %+v", result.Diagnostics)
		}
	}
}

func TestGuardedArmsAgreeAfterOverridingChild(t *testing.T) {
	for _, tc := range []struct{ first, second, resumed string }{
		{"USER_M=0", "USER_K=0", "USER_K=0"},
		{"USER_M=1", "USER_M=0", "USER_M=1"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			source := fmt.Sprintf("@MAIN\n#DIM USER_K\n#DIM USER_M\n#DIM USER_Z\nUSER_K=1\nUSER_M=1\n[IF FLAG]\nUSER_K=0\n[IF OTHER]\n%s\n[ELSE]\n%s\n[ENDIF]\n%s\n[ELSE]\nUSER_K=0\n[ENDIF]\nSKIPDISP 0\nUSER_Z=0\nPRINTV 1/USER_K\nPRINTV 1/USER_Z\nRETURN\n", tc.first, tc.second, tc.resumed)
			for _, defines := range []map[string]bool{nil, {}, {"FLAG": true}, {"OTHER": true}, {"FLAG": true, "OTHER": true}} {
				result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full", Defines: defines, Proofs: true})
				var lines []int
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" {
						lines = append(lines, diagnostic.Line)
					}
				}
				if len(lines) != 1 || lines[0] != 20 {
					t.Fatalf("%s defines=%v: failures = %v: %+v", engine, defines, lines, result.Diagnostics)
				}
			}
		}
	}
}

func TestEmptyNestedConditionPreservesParentReturn(t *testing.T) {
	source := "@MAIN\n#DIM USER_K\n#DIM USER_M\n#DIM USER_Z\nUSER_K=1\nUSER_M=1\n[IF FLAG]\nUSER_K=0\n[IF OTHER]\n[ELSE]\n[ENDIF]\n[ELSE]\nRETURN\n[ENDIF]\nSKIPDISP 0\nUSER_Z=0\nPRINTV 1/USER_K\nPRINTV 1/USER_Z\nRETURN\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, defines := range []map[string]bool{nil, {"FLAG": true}, {"FLAG": true, "OTHER": true}} {
			result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full", Defines: defines, Proofs: true})
			var lines []int
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					lines = append(lines, diagnostic.Line)
				}
			}
			if len(lines) != 1 || lines[0] != 17 {
				t.Fatalf("%s defines=%v: failures = %v: %+v", engine, defines, lines, result.Diagnostics)
			}
		}
		for _, defines := range []map[string]bool{{}, {"OTHER": true}} {
			result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full", Defines: defines, Proofs: true})
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					t.Fatalf("%s defines=%v: unreachable failure: %+v", engine, defines, result.Diagnostics)
				}
			}
		}
	}
}

func TestDeepEmptyNestedConditionPreservesParentReturn(t *testing.T) {
	source := "@MAIN\n#DIM USER_K\n#DIM USER_M\n#DIM USER_Z\nUSER_K=1\nUSER_M=1\n[IF FLAG]\nUSER_K=0\n[IF OTHER]\n[IF THIRD]\n[ENDIF]\n[ELSE]\n[ENDIF]\n[ELSE]\nRETURN\n[ENDIF]\nSKIPDISP 0\nUSER_Z=0\nPRINTV 1/USER_K\nPRINTV 1/USER_Z\nRETURN\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
		var lines []int
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA146" {
				lines = append(lines, diagnostic.Line)
			}
		}
		if len(lines) != 1 || lines[0] != 19 {
			t.Fatalf("%s: failures = %v: %+v", engine, lines, result.Diagnostics)
		}
	}
}

func TestRepeatedConditionalChoice(t *testing.T) {
	for _, tc := range []struct {
		action string
		fault  bool
	}{{"USER_K=0", true}, {"RETURN", false}} {
		source := "@MAIN\n#DIM USER_K\nUSER_K=1\n[IF FLAG]\n" + tc.action + "\n[ENDIF]\n[IF FLAG]\n[ELSE]\n" + tc.action + "\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_K\nRETURN\n"
		if !tc.fault {
			source = strings.Replace(source, "USER_K=1", "USER_K=0", 1)
		}
		result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
		found := false
		for _, d := range result.Diagnostics {
			if d.Code == "ERA146" && d.Line == 12 {
				found = true
			}
		}
		if found != tc.fault {
			t.Fatalf("%s: %+v", tc.action, result.Diagnostics)
		}
	}
}
