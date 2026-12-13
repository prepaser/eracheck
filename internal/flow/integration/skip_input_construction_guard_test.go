package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestInputConstructionChangesSkipBeforeGuard(t *testing.T) {
	for _, test := range []struct {
		name, input, method string
		wantSkip, wantZero  bool
	}{
		{"cleared", `INPUTS {GETNUM(ITEMPRICE,"KEY",MUTATE())}`, "SKIPDISP 0", false, false},
		{"set", `INPUTS {GETNUM(ITEMPRICE,"KEY",MUTATE())}`, "SKIPDISP 1", true, false},
		{"mutable-key", `INPUTS {GETNUM(ITEMPRICE,STR:0,MUTATE())}`, "SKIPDISP 0", true, false},
		{"cleared-with-divisor", `INPUTS {GETNUM(ITEMPRICE,"KEY",MUTATE())},1/USER_X`, "SKIPDISP 0", false, false},
		{"unknown-effect", `INPUTS {GETNUM(ITEMPRICE,"KEY",MUTATE())},1/USER_X`, "SKIPDISP ARG", false, false},
		{"conditional-form-construction", `INPUTS \@0?{GETNUM(ITEMPRICE,"KEY",MUTATE())}#safe\@,1/USER_X`, "SKIPDISP 0", false, false},
		{"nested-form-construction", `INPUTS {STRLENS(@"{GETNUM(ITEMPRICE,"KEY",MUTATE())}")}`, "SKIPDISP 0", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			for _, name := range []string{"ERB", "CSV"} {
				if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("ITEMPRICE,100\nSTR,100\n"), 0o600)
			source := "@MAIN\n#DIM USER_X\nUSER_X=0\nSKIPDISP 1\n" + test.input + "\nRETURN\n@MUTATE\n#FUNCTION\n" + test.method + "\nRETURNF 1\n"
			mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA215", 5); got != test.wantSkip {
				t.Errorf("ERA215 = %v, want %v: %+v", got, test.wantSkip, result.Diagnostics)
			}
			if got := hasDiagnostic(result, "ERA146", 5); got != test.wantZero {
				t.Errorf("ERA146 = %v, want %v: %+v", got, test.wantZero, result.Diagnostics)
			}
		})
	}
}

func TestInputConstructionUsesSourceDeclaredArrays(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"ERB", "CSV"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("STR,100\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "ERB", "global.erh"), []byte("#DIM USER_PRICE,100\n"), 0o600)
	source := "@MAIN\nSKIPDISP 1\nINPUTS {GETNUM(USER_PRICE,STR:0,MUTATE())}\nRETURN\n@MUTATE\n#FUNCTION\nSKIPDISP 0\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA215", 3) {
		t.Fatalf("a mutable key must not execute the method during construction: %+v", result.Diagnostics)
	}
}

func TestInputConstructorEffectsDoNotLeaveStaleSkipState(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"ERB", "CSV"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("ITEMPRICE,100\n"), 0o600)
	source := "@MAIN\nSKIPDISP 1\nINPUTS {GETNUM(ITEMPRICE,\"KEY\",MUTATE())}\nINPUT\nRETURN\n@MUTATE\n#FUNCTION\nSKIPDISP ARG\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA215", 3) || hasDiagnostic(result, "ERA215", 4) {
		t.Fatalf("uncertain constructor effects must not preserve a definite skip state: %+v", result.Diagnostics)
	}
}

func TestInputConstructorRuntimeMouseDoesNotPreserveSkipOff(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"ERB", "CSV"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("ITEMPRICE,100\n"), 0o600)
	source := "@MAIN\n#DIM USER_X\nUSER_X=0\nSKIPDISP 1\nINPUTS {GETNUM(ITEMPRICE,\"KEY\",MUTATE())},MOUSE()\nINPUT 1/USER_X\nRETURN\n@MUTATE\n#FUNCTION\nSKIPDISP 0\nRETURNF 1\n@MOUSE\n#FUNCTION\nSKIPDISP 1\nRETURNF 0\n"
	mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 6) {
		t.Fatalf("the input mouse method can enable skipping before the next input: %+v", result.Diagnostics)
	}
}

func TestInputConstructorRejectsForbiddenReferenceAuthority(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"ERB", "CSV"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("ITEMPRICE,-1\nSTR,100\n"), 0o600)
	source := "@MAIN\nSKIPDISP 1\nINPUTS {GETNUM(ITEMPRICE,STR:0,MUTATE())}\nRETURN\n@MUTATE\n#FUNCTION\nSKIPDISP 0\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA215", 3) {
		t.Fatalf("a forbidden reference cannot certify that the input reaches its skip guard: %+v", result.Diagnostics)
	}
}

func TestInputConstructorCanBeCachedAcrossLoopVisits(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"ERB", "CSV"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("ITEMPRICE,100\n"), 0o600)
	source := "@MAIN\n#DIM USER_X\nUSER_X=1\nREPEAT 2\nSKIPDISP 1\nINPUTS {GETNUM(ITEMPRICE,\"KEY\",MUTATE())},1/USER_X\nUSER_X=0\nREND\nRETURN\n@MUTATE\n#FUNCTION\nSKIPDISP 0\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 6) || hasDiagnostic(result, "ERA215", 6) {
		t.Fatalf("the first and cached visits have different guard behavior: %+v", result.Diagnostics)
	}
}

func TestInputConstructionFaultPrecedesSkipGuard(t *testing.T) {
	for _, input := range []string{"INPUTS {1/0},0", "INPUTS before {1/0} after,0", "TINPUT 1/0,0"} {
		t.Run(input, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\nSKIPDISP 1\n" + input + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA146", 3) || hasDiagnostic(result, "ERA215", 3) {
				t.Fatalf("input construction must fail before the skip guard: %+v", result.Diagnostics)
			}
		})
	}
}
