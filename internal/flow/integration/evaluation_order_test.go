package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestRuntimeGuardedEvaluationPreservesAbstractState(t *testing.T) {
	tests := []struct {
		name   string
		source string
		engine string
		line   int
		fault  bool
	}{
		{"unary minus re-evaluates resource call", "@MAIN\n#DIM USER_X\nMAP_RELEASE \"K\"\nUSER_X=-MAP_CREATE(\"K\")\nPRINTV 1/(USER_X+1)\n", "", 5, false},
		{"array shift zero skips fill value", "@MAIN\n#DIM USER_A,1\n#DIM USER_N\nUSER_A:0=0\nUSER_N=0\nARRAYSHIFT USER_A,0,1/USER_N\nPRINTV 1/USER_A:0\n", "", 7, true},
		{"array shift zero count preserves array", "@MAIN\n#DIM USER_A,1\n#DIM USER_N\nUSER_A:0=0\nUSER_N=0\nARRAYSHIFT USER_A,1,1/USER_N,0,0\nPRINTV 1/USER_A:0\n", "", 7, true},
		{"array shift evaluates count before fill", "@MAIN\n#DIM USER_A,1\n#DIM USER_N\nUSER_N=0\nARRAYSHIFT USER_A,1,1,0,1/USER_N\n", "", 5, true},
		{"array shift retains literal restructuring fault", "@MAIN\n#DIM USER_A,1\nARRAYSHIFT USER_A,0,1/0\n", "", 3, true},
		{"array shift keeps count side effects", "@MAIN\n#DIM USER_A,1\n#DIM USER_N\nUSER_N=0\nARRAYSHIFT USER_A,1,1,0,VARSETEX(\"USER_N\",1)\nPRINTV 1/USER_N\n", "", 6, false},
		{"array shift does not trust stale count after start", "@MAIN\n#DIM USER_A,1\n#DIM USER_N\n#DIM USER_Z\nUSER_N=0\nUSER_Z=0\nARRAYSHIFT USER_A,1,1/USER_Z,VARSETEX(\"USER_N\",1),USER_N\n", "", 7, true},
		{"array shift evaluates target before shift", "@MAIN\n#DIM USER_A,2\n#DIM SHIFT\n#DIM USER_N\nSHIFT=0\nUSER_N=0\nARRAYSHIFT USER_A:VARSETEX(\"SHIFT\",1),SHIFT,1/USER_N,0,1\n", "", 7, true},
		{"array shift literal zero ignores target state changes", "@MAIN\n#DIM USER_A,2\n#DIM USER_N\n#DIM USER_Z\nUSER_N=0\nUSER_Z=0\nARRAYSHIFT USER_A:VARSETEX(\"USER_N\",1),0,1/USER_Z\n", "", 5, false},
		{"empty html string lines skips width", "@MAIN\n#DIM USER_N\n#DIM USER_X\nUSER_N=0\nUSER_X=HTML_STRINGLINES(\"\",1/USER_N)\n", testEngineEM, 5, false},
		{"html string lines retains literal restructuring fault", "@MAIN\n#DIM USER_X\nUSER_X=HTML_STRINGLINES(\"\",1/0)\n", testEngineEM, 3, true},
		{"unknown html text does not force width", "@MAIN(ARGS)\n#DIM USER_N\n\n#DIM USER_X\nUSER_N=0\nUSER_X=HTML_STRINGLINES(ARGS,1/USER_N)\n", testEngineEM, 6, false},
		{"html text callback can skip width after its effects", "@MAIN\n\n#DIM USER_X\nRESULT=0\nUSER_X=HTML_STRINGLINES(MAKE(),1/RESULT)\n@MAKE\n#FUNCTIONS\nRESULT=1\nRETURNF \"\"\n", testEngineEM, 5, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var result Result
			if test.engine == "" {
				result = analyzeSource(t, test.source, model.Config{})
			} else {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o600)
				analyzed, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				result = analyzed
			}
			if test.fault {
				assertNoUnexpectedErrors(t, result, "ERA146")
			} else {
				assertNoUnexpectedErrors(t, result)
			}
			got := hasDiagnostic(result, "ERA146", test.line)
			if got != test.fault {
				t.Fatalf("ERA146 = %v, want %v: %#v", got, test.fault, result.Diagnostics)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" && diagnostic.Line != test.line {
					t.Fatalf("unexpected zero-divisor diagnostic: %#v", result.Diagnostics)
				}
			}
			if (test.name == "array shift retains literal restructuring fault" || test.name == "html string lines retains literal restructuring fault") && countDiagnostics(result.Diagnostics, "ERA146") != 1 {
				t.Fatalf("literal restructuring fault was diagnosed more than once: %#v", result.Diagnostics)
			}
		})
	}
}

func TestExpressionMutationOrderDoesNotProveStaleCondition(t *testing.T) {
	for _, expression := range []string{"MUTATE() && USER_X==0", "MUTATE()?USER_X==0#0", "MUTATE()!=USER_X"} {
		t.Run(expression, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM USER_X\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nUSER_X=0\nIF "+expression+"\nPRINTL impossible\nENDIF\nRETURN\n@MUTATE\n#FUNCTION\nUSER_X=1\nRETURNF 1\n"), 0o600)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == 3 && strings.Contains(diagnostic.Message, "provably true") {
					t.Fatalf("stale condition was certified: %+v", result.Diagnostics)
				}
			}
		})
	}
}

func TestAssignmentReadsBeforeSiblingMutation(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM USER_G\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_X\nUSER_G=0\nUSER_X=READ()+MUTATE()\nIF USER_X==2\nPRINTL impossible\nENDIF\nRETURN\n@READ\n#FUNCTION\nRETURNF USER_G\n@MUTATE\n#FUNCTION\nUSER_G=1\nRETURNF 1\n"), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 5 && strings.Contains(diagnostic.Message, "provably true") {
			t.Fatalf("assignment used post-call inputs: %+v", result.Diagnostics)
		}
	}
}

func TestAssignmentTargetMutationPrecedesValue(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM USER_X\n#DIM USER_A,2\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nUSER_X=0\nUSER_A:MUTATE()=USER_X\nPRINTV 1/USER_A:0\nRETURN\n@MUTATE\n#FUNCTION\nUSER_X=1\nRETURNF 0\n"), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 4) {
		t.Fatalf("assignment RHS used pre-target state: %+v", result.Diagnostics)
	}
}

func TestNestedCallEffectsPrecedeResourceAndCharacterTransfers(t *testing.T) {
	for _, test := range []struct {
		name, source string
		line         int
	}{
		{
			name: "resource existence",
			source: `@MUTATE
#FUNCTIONS
MAP_RELEASE "m"
RETURNF "m"
@MAIN
MAP_CREATE "m"
OUT = MAP_EXIST(MUTATE())
IF OUT != 1
PRINTL live
ENDIF
`,
			line: 8,
		},
		{
			name: "resource create",
			source: `@MUTATE
#FUNCTIONS
MAP_RELEASE "m"
RETURNF "m"
@MAIN
MAP_CREATE "m"
OUT = MAP_CREATE(MUTATE())
IF OUT != 0
PRINTL live
ENDIF
`,
			line: 8,
		},
		{
			name: "character count",
			source: `@MUTATE
#FUNCTION
ADDVOIDCHARA
RETURNF 0
@MAIN
DELALLCHARA
ADDVOIDCHARA
ADDCOPYCHARA MUTATE()
IF CHARANUM != 2
PRINTL live
ENDIF
`,
			line: 9,
		},
		{
			name: "character count through pure wrapper",
			source: `@MUTATE
#FUNCTION
ADDVOIDCHARA
RETURNF 0
@MAIN
DELALLCHARA
ADDVOIDCHARA
ADDCOPYCHARA ABS(MUTATE())
IF CHARANUM != 2
PRINTL live
ENDIF
`,
			line: 9,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA200", test.line) {
				t.Fatalf("nested call state was applied after the outer transfer: %#v", result.Diagnostics)
			}
		})
	}
}

func TestNestedCallCanCreateCharacterBeforeArgumentCheck(t *testing.T) {
	root := t.TempDir()
	source := "@MUTATE\n#FUNCTION\nADDVOIDCHARA\nRETURNF 0\n@MAIN\nDELALLCHARA\nADDCOPYCHARA MUTATE()\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA156", 7) || hasDiagnostic(result, "ERA178", 7) {
		t.Fatalf("argument check used pre-call character state: %#v", result.Diagnostics)
	}
}

func TestHTMLStringLinesOptionalWidthEffectsAreNotMandatory(t *testing.T) {
	for name, source := range map[string]string{
		"builtin setter":        "@MAIN(ARGS)\n\n#DIM USER_X\nVALUE=0\nUSER_X=HTML_STRINGLINES(ARGS,VARSETEX(\"VALUE\",1))\nIF VALUE==0\nPRINTL stale\nENDIF\n",
		"user function":         "@MAIN(ARGS)\n\n#DIM USER_X\nVALUE=0\nUSER_X=HTML_STRINGLINES(ARGS,MUTATE())\nIF VALUE==0\nPRINTL stale\nENDIF\n@MUTATE\n#FUNCTION\nVALUE=1\nRETURNF 1\n",
		"user function divisor": "@MAIN(ARGS)\n\n#DIM USER_X\nVALUE=0\nUSER_X=HTML_STRINGLINES(ARGS,MUTATE())\nPRINTV 1/VALUE\n@MUTATE\n#FUNCTION\nVALUE=1\nRETURNF 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "globals.erh"), []byte("#DIM VALUE\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			if hasDiagnostic(result, "ERA200", 7) || name == "user function divisor" && hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("optional HTML width effect was treated as mandatory: %#v", result.Diagnostics)
			}
		})
	}
}
