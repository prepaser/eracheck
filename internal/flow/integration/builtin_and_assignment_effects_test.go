package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestLegacyWinAPIGraphicsGuardSkipsArguments(t *testing.T) {
	const source = "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO=0\nUSER_N=GCREATED(1/USER_ZERO)\nRETURN\n"
	for _, test := range []struct {
		name, config, engine string
		wantDivision         bool
	}{
		{name: "legacy WINAPI", config: "\ufeff描画インターフェース:WINAPI\n", engine: testEngine1824},
		{name: "legacy default", engine: testEngine1824, wantDivision: true},
		{name: "modern coerces WINAPI", config: "\ufeff描画インターフェース:WINAPI\n", engine: testEngineEM, wantDivision: true},
		{name: "common mode unknown", config: "\ufeff描画インターフェース:WINAPI\n", engine: "common", wantDivision: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			if test.config != "" {
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte(test.config), 0o600)
			}
			result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine, AnalysisLevel: "medium"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 5); got != test.wantDivision {
				t.Fatalf("ERA146 = %v, want %v: %+v", got, test.wantDivision, result.Diagnostics)
			}
		})
	}
}

func TestMetadataSelectorCallsPreserveLoopCounters(t *testing.T) {
	const source = "@MUTATE\n#FUNCTION\nUSER_I=-1\nRETURNF 0\n@MAIN\nFOR USER_I,0,3\nFOR USER_J,0,2\nUSER_N=GETNUM(USER_T:MUTATE(),\"KEY\")\nNEXT\nIF USER_I<0\nPRINTL impossible\nENDIF\nNEXT\nRETURN\n"
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		for _, selector := range []string{"USER_T:MUTATE()", `USER_T:(STRLENS(@"{STRLENS("))")}")+MUTATE())`} {
			t.Run(engine+selector, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM USER_I\n#DIM USER_J\n#DIM USER_T,2\n#DIM USER_N\n"), 0o600)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(strings.Replace(source, "USER_T:MUTATE()", selector, 1)), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if !hasDiagnostic(result, "ERA200", 10) {
					t.Fatalf("ignored selector lost counter range: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestPlainStringAssignmentDoesNotPublishExpressionValue(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIMS GLOBAL USER_S\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@SET\nUSER_S=\"x\"\nRETURN\n@MAIN\nCALL SET\nIF USER_S==\"x\"\nPRINTL body\nENDIF\nRETURN\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA200", 6) {
		t.Fatalf("raw string assignment published the parsed expression value: %+v", result.Diagnostics)
	}
}

func TestBuiltinTransferAppliesNestedCallEffectsBeforeMutation(t *testing.T) {
	tests := []struct {
		name, command string
		line          int
	}{
		{name: "varset", command: "#DIM USER_A,3\nUSER_Y = 0\nVARSET USER_A,M()", line: 9},
		{name: "setbit", command: "#DIM USER_X\nUSER_Y = 0\nUSER_X = 0\nSETBIT USER_X,M()", line: 10},
		{name: "swap", command: "#DIM USER_A,3\n#DIM USER_B,3\nUSER_Y = 0\nSWAP USER_A:M(),USER_B:0", line: 10},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, level := range []string{"medium", "full"} {
				t.Run(level, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM USER_Y\n"), 0o600)
					source := "@M\n#FUNCTION\nUSER_Y = 1\nRETURNF 0\n@MAIN\n" + test.command + "\nIF USER_Y == 0\nPRINTL stale\nENDIF\nRETURN\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level})
					if err != nil {
						t.Fatal(err)
					}
					assertNoUnexpectedErrors(t, result)
					if hasDiagnostic(result, "ERA200", test.line) {
						t.Fatalf("nested call state was applied after %s at %s: %+v", test.name, level, result.Diagnostics)
					}
				})
			}
		})
	}
}

func TestFlowFormalIndexUsesRuntimeBuiltinPolicy(t *testing.T) {
	for _, test := range []struct {
		name, config, engine string
		wantDiagnostic       bool
	}{
		{name: "unavailable", engine: testEngine1824, wantDiagnostic: true},
		{name: "modern EM ignores legacy function case setting", config: "IgnoreCase:YES\nCompatiFunctionNoignoreCase:YES\n", engine: testEngineEM},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if test.config != "" {
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte(test.config), 0o600)
			}
			term := "GETDOINGFUNCTION()"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@F(ARG:"+term+")\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine, AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA176", 1); got != test.wantDiagnostic {
				t.Fatalf("formal index diagnostic = %v, want %v: %+v", got, test.wantDiagnostic, result.Diagnostics)
			}
		})
	}
}

func TestBuiltinTransferPreservesNestedReferenceWrites(t *testing.T) {
	for _, level := range []string{"medium", "full"} {
		t.Run(level, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM USER_A\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@M(USER_REF)
#FUNCTION
#DIM REF USER_REF
USER_REF = 1
RETURNF 0
@MAIN
#DIM USER_B,3
USER_A = 0
VARSET USER_B,M(USER_A)
IF USER_A == 0
PRINTL stale
ENDIF
RETURN
`), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			if hasDiagnostic(result, "ERA200", 10) {
				t.Fatalf("nested REF write was lost at %s: %+v", level, result.Diagnostics)
			}
		})
	}
}

func TestMetadataSelectorNestedQuotesDoNotEvaluateIndex(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_A,2
#DIM USER_N
USER_N = GETNUM(ITEMPRICE:(STRLENS(@"{STRLENS("))")}") + USER_A:4), "KEY")
USER_N = USER_A:4
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA138", 4) || !hasDiagnostic(result, "ERA138", 5) {
			t.Fatalf("%s: unexpected selector/index diagnostics: %+v", engine, result.Diagnostics)
		}
	}
}
