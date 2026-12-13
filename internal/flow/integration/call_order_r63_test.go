package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestOptionalMethodRejectedBindingContinues(t *testing.T) {
	for _, command := range []string{"TRYCALLF", "TRYCALLFORMF"} {
		for _, test := range []struct {
			name, args  string
			first, tail bool
		}{
			{"too many", "1/USER_Z,2", false, true},
			{"bad type", "TOSTR(1/USER_Z)", false, true},
			{"bad type mutation", "TOSTR(++USER_Z)", false, true},
			{"string literal", `"bad"`, false, true},
			{"skipped mutation", "++USER_Z,2", false, true},
			{"valid", "1/USER_Z", true, false},
		} {
			t.Run(command+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\n" + command + " USER_F," + test.args +
					"\nPRINTV 1/USER_Z\nRETURN\n@USER_F(ARG)\n#FUNCTION\nRETURNF 1\n"
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA146", 5) != test.first || hasDiagnostic(result, "ERA146", 6) != test.tail {
					t.Fatalf("%+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestCallRejectsArgumentsBeforeEvaluation(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		for _, test := range []struct {
			name, config, command, callee, firstCode string
			first, tail                              bool
		}{
			{"missing", "NO", "CALL TARGET,1/USER_Z", "@TARGET(FLAG:1,FLAG:2)\nRETURN\n", "ERA174", false, false},
			{"missing allowed", "YES", "CALL TARGET,1/USER_Z", "@TARGET(FLAG:1,FLAG:2)\nRETURN\n", "", true, false},
			{"missing first", "NO", "CALL TARGET(,1/USER_Z)", "@TARGET(FLAG:1,FLAG:2)\nRETURN\n", "ERA174", false, false},
			{"bad ref", "NO", "CALL TARGET,1/USER_Z,1", "@TARGET(FLAG:1,USER_A)\n#DIM REF USER_A\nRETURN\n", "ERA172", false, false},
			{"valid ref", "NO", "CALL TARGET,1/USER_Z,USER_A", "@TARGET(FLAG:1,USER_A)\n#DIM REF USER_A\nRETURN\n", "", true, false},
		} {
			if engine == testEngine1824 && test.config == "YES" {
				continue
			}
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Allow arguments omission for user functions:"+test.config+"\n"), 0o600)
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_A,2\nUSER_Z=0\nSKIPDISP 0\n" + test.command + "\nPRINTV 1/USER_Z\nRETURN\n" + test.callee
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA146", 6) != test.first || hasDiagnostic(result, "ERA146", 7) != test.tail ||
					test.firstCode != "" && !hasDiagnostic(result, test.firstCode, 6) {
					t.Fatalf("error=%v diagnostics=%+v", err, result.Diagnostics)
				}
			})
		}
	}
}

func TestCallConstructionRejectsActualBeforeReduction(t *testing.T) {
	for _, command := range []string{
		`CALL USER_F[1](STRLENS(1))`,
		`CALL USER_F[1/0](STRLENS(1))`,
		`CALL USER_F [1/0] (STRLENS(1))`,
		`CALL USER_F(1,STRLENS("a",2))`,
	} {
		t.Run(command, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\n" + command +
				"\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F(ARG,ARG:1)\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, "ERA178", 5) || hasDiagnostic(result, "ERA146", 5) || hasDiagnostic(result, "ERA146", 7) {
				t.Fatalf("%+v", result.Diagnostics)
			}
		})
	}
}

func TestCallConstructionResolvesNestedOverrideType(t *testing.T) {
	for _, command := range []string{
		`CALL USER_F,UNICODEBYTE(STRLENS("a"))`,
		`PRINTFORM {UNICODEBYTE(STRLENS("a"))}`,
	} {
		t.Run(command, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Allow overriding system functions:YES\n"), 0o600)
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\n" + command +
				"\nPRINTV 1/USER_Z\nRETURN\n@USER_F(ARG)\nRETURN\n@STRLENS(ARGS)\n#FUNCTIONS\nRETURNF \"a\"\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if err != nil || hasDiagnostic(result, "ERA178", 5) || !hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("error=%v diagnostics=%+v", err, result.Diagnostics)
			}
		})
	}
}
